# tlsx adapter (M08) — `tls.fingerprint`

Bọc `tlsx` (ProjectDiscovery) theo capability `tls.fingerprint` (MVP plug & play): nhận các khóa
`service:<ip>:<port>/tcp` đã biết mở, trả về chứng chỉ TLS server trình và tham số phiên đã thương
lượng. Toàn bộ package nằm dưới `adapters/m08/tlsx/`; lõi không có mã nào của tool — đây là bằng
chứng "thêm một tool không sửa core".

| Hạng mục | Giá trị |
| --- | --- |
| Capability | `tls.fingerprint` |
| Input schema | `schema://tls/fingerprint/v2` — `targets` (khóa `service:…/tcp`), `ports`, `concurrency`, `timeout_seconds` |
| Tool | tlsx `v1.2.2` (2025-11-17) |
| Image | `docker.io/projectdiscovery/tlsx:v1.2.2@sha256:8a329810…`, upstream, không sửa |
| Giấy phép | MIT (LICENSE upstream; SBOM CycloneDX của chính image: [`sbom.cdx.json`](sbom.cdx.json), 427 component, do Syft pin `v1.57.1` sinh từ `podman save` của image) |
| Adapter version | `1.0.0` |
| Manifest | [`manifest.yaml`](manifest.yaml) — byte trùng `contracts/fixtures/valid/manifest.tlsx.yaml` |
| Parser | `adapters.m08.tlsx.parser:parse` |
| Lab run | [`fixtures/lab/`](fixtures/lab/) — bytes thật của lần chạy MVP; chạy lại: `make lab-tlsx` |

## Vì sao pin v1.2.2 (luật 14 ngày)

`v1.5.0` phát hành 2026-11-18, mới 11 ngày ở ngày nhận (2026-11-29) nên chưa đủ 14 ngày — đủ điều
kiện từ 2026-12-02. `v1.4.0` và `v1.3.0` không phát hành image. `v1.2.2` (2025-11-17) là bản mới nhất
vừa cũ hơn 14 ngày vừa có image. Nâng pin là một commit: `deploy/lab/images.env`,
`manifest.yaml`, bản copy contract, `deploy/lab/inventory.json`, `deploy/lab/runner-profile.json`
và ghi lại `fixtures/lab/` + `sbom.cdx.json`.

## Manifest và mạng

- `acceptsTargetKinds: [service]`, `targetBinding: required` + `targetPorts: from_input`: binding
  egress dựng từ `input.ports`, không từ output.
- `runtime.targetsFormat: host_port`: M06 ghi `/in/targets.txt` là `host:port`; tlsx đọc cổng **từ
  dòng trong file** (đã đo: cùng danh sách với `:80` không TLS thì tool không ghi dòng nào), nên
  manifest không truyền `-p`. `/udp` bị từ chối trước khi tạo container.
- `egressMode: broker` + `proxyAware: true` + `proxyFlag: -proxy`, `proxyFlagFormat: url` — tlsx
  **không** đọc `HTTP(S)_PROXY` cho handshake (nó tự `dial` qua `golang.org/x/net/proxy.FromURL`),
  nên khai báo trung thực là cần cờ riêng; M06 từ chối job internet-profile nếu profile deployment
  không truyền `-proxy` (fail closed). Profile lab chạy trên mạng lab nên không cần proxy.
  Lưu ý cho deployment internet: token `${broker_socks}` là `host:port` trần và tlsx đòi scheme, nên
  entry profile phải là `-proxy ${broker_http}` (`url` mới hợp lệ); placeholder không được nhúng
  trong một argv element khác.
- `-duc` tắt kiểm tra cập nhật (không có request nào ra ngoài trong lab).

## Parser

`parse(output_dir, task, evidence)` đọc `result.jsonl` (`-l /in/targets.txt -j -silent -duc -o …`);
mỗi dòng là một endpoint bắt tay TLS thành công: `ip`, `port` (chuỗi), `tls_version`, `cipher`,
`subject_cn`, `subject_an`, `issuer_cn`/`issuer_dn`, `not_before`, `not_after`,
`fingerprint_hash.sha256`.

- Khóa dịch vụ dựng từ `ip`/`port` (IPv6 bọc `[]`, IPv4-mapped thu về IPv4 như `aegis-norm/1`); một
  dòng nói về dịch vụ **không nằm trong** `input.targets` là output hỏng (`ParserInputError`), không
  được gán bừa. Dòng thứ hai cho cùng một dịch vụ cũng là lỗi (argv pin chỉ probe mỗi target một lần).
- `tls.certificate` = `{subject_cn, sans[], issuer, not_before, not_after, sha256}` — đúng hình dạng
  registry predicate mô tả. `sans` lấy `subject_an`, lowercase, bỏ dấu chấm cuối, khử trùng, sắp xếp
  (dạng so sánh DNS, không phải thứ tự tool trả). `not_before`/`not_after` chuẩn hoá
  `YYYY-MM-DDTHH:MM:SSZ`. Thiếu fingerprint hoặc mốc hiệu lực là lỗi, không ghi một chứng chỉ dở.
- `tls.server` = `{tls_version, cipher}` — phiên đã thương lượng, `tls_version` lowercase như tool
  báo (`tls13`).
- Không emit: `subject_dn`/`issuer_dn` thô, `serial`, `tls_connection`, `sni`,
  `mismatched`/`expired`/`self_signed` (tool phán theo SNI nó gửi; với target IP thì SNI là địa chỉ
  chứ không phải tên trên chứng chỉ — phán quyết xác minh thuộc M21), `timestamp` (observed_at do
  collector gán).
- Parser thuần (không mạng/env/đồng hồ/DB); cùng file → cùng output.

## Fixture

`fixtures/lab/result.jsonl` là output thật của một lần chạy trên lab (`web.lab.aegis.test` =
`10.114.53.211:443`, nginx 1.18.0 với chứng chỉ từ lab CA dùng-một-lần; mạng `aegis-lab-lab`, không
route ra ngoài). `run.json` ghi lệnh, pin, digest file; `expected.json` là kết quả parse. Test đối
chiếu với kỳ vọng độc lập [`deploy/lab/fixtures/tlsx.expected.json`](../../../../deploy/lab/fixtures/tlsx.expected.json)
(CN/SAN/issuer do lab khai, không từ parser) chứ không chỉ so parser với chính nó; fingerprint và
ngày hiệu lực **không** ghim vì lab dựng lại sẽ phát chứng chỉ mới.
