# Quyết định kiến trúc và cổng contract S1

## D29 — chỉ đạo chủ sản phẩm ngày 2026-11-16

Thiết kế theo các thành phần: AI agent điều phối; sandbox thực thi tool; MCP chuẩn hóa lời gọi agent–tool; CSDL metadata; CSDL graph tài sản/quan hệ; giao diện; S3 raw; collector/ingestion. Không có tier/profile hoặc cơ chế đổi tên tương đương để phân loại quyền chạy. Priority và dependency chỉ mô tả thứ tự công việc.

CPU/RAM/timeout, cách ly mạng, schema validation, ngân sách và provenance là thuộc tính thực thi cụ thể. Model dùng provider/model cấu hình trực tiếp. Tool chuyên biệt được tích hợp qua adapter, không là nền tảng bắt buộc mới.

Phạm vi nghiệp vụ vẫn gồm pentest chủ động, xác minh động và kiểm thử credential. Các năng lực được biểu diễn bằng tool/input, priority và dependency. Việc hợp nhất giữ các quyết định còn hiệu lực về bằng chứng, cảnh báo và chất lượng finding tại nguồn phụ trách; thay đổi mô hình điều phối không tự hủy các yêu cầu đó.

## Chỉ đạo chủ sản phẩm ngày 2026-11-28 (phạm vi G2)

- Xác minh động làm đủ chức năng; kiểm dạng khai thác chỉ chạy trong lab cô lập, trên internet chỉ đọc version/cấu hình của domain thuộc chủ sản phẩm. Cách biểu diễn ràng buộc này cùng D29 sẽ chốt sau bản thiết kế xác minh G2.
- Email/keyword tới finding chuyển sang G3; Telegram tạm bỏ khỏi G2 và chuyển sang G3.
- Severity: đánh giá mọi finding trong ngân sách LLM của campaign; hết ngân sách thì UNRATED có lý do.
- Secret giữ cleartext theo luật dữ liệu hiện hành.
- Contract v2 được sửa tại chỗ tới khi ký cổng G2; dữ liệu dev không tương thích được reset.

D29 — bổ sung ngày 2026-11-28: Kiểm chứng động chỉ chạy một tập check đã duyệt, khai trong pack có hash; đây là ràng buộc đầu vào của tool, không phải tier/profile hay cơ chế đổi tên để phân loại quyền chạy. Mỗi check khai `class` (E1 cấu hình | L1 hành vi | C1 credential) và `labOnly` trong pack đã duyệt; check L1/C1 chỉ được ký khi `network_profile` đã ký của chiến dịch là `lab`. Ba lớp kiểm lại, fail closed: M05 lúc ký (danh sách check được duyệt trong cấu hình triển khai + profile đã ký), M06 lúc chạy (pack + hash từng file + `labOnly` + ảnh provider) và profile triển khai (template L1 chỉ có trong `deploy/lab`, profile internet không có entry Nuclei). Danh sách duyệt là cấu hình triển khai, không phải thuộc tính người dùng hay chiến dịch; không có đường nào để người vận hành bật một check L1 trên internet. CPU/RAM/timeout, cách ly mạng, schema validation, ngân sách và provenance vẫn là thuộc tính thực thi cụ thể như đoạn trên. Check lab đầu tiên được chủ duyệt: `cve-2021-41773-traversal` (chủ sản phẩm 2026-11-28).

## Chỉ đạo chủ sản phẩm ngày 2026-11-29 và 2026-11-30 (finding, xác minh, ngân sách đánh giá)

- Finding được sinh ngay khi campaign còn chạy để operator yêu cầu xác minh động trong lúc đó; yêu cầu xác minh trên campaign đã kết thúc bị từ chối (403), không mở lại campaign và không tạo campaign xác minh riêng (2026-11-29).
- httpx dò thêm một đường dẫn không tồn tại cho mỗi application, áp dụng cả profile lab lẫn internet (2026-11-29).
- Đánh giá lại mức nghiêm trọng do intel đổi tính vào ngân sách LLM của campaign đầu tiên ghi nhận finding; campaign đó hết ngân sách thì không đánh giá lại, không có ngân sách nền tảng riêng. Lần bị từ chối là một dòng lịch sử và không thay mức đã chấm (2026-11-30).

## Lựa chọn triển khai giữ lại

Python 3.14; Temporal + LangGraph; Podman rootless; UUIDv7; PostgreSQL metadata; Neo4j projection; SeaweedFS/S3; collector tải raw và parser cô lập; evidence SHA-256; lịch sử append-only và trạng thái có history; React/TypeScript cho UI. Các lựa chọn này đã có trong thiết kế, chưa có bằng chứng triển khai dịch vụ.

`policy_version`, `policy_snapshot`, `policy_decision` và ApprovedTask là tên kỹ thuật cho cấu hình/kiểm hợp đồng thực thi, không tạo quy trình phê duyệt thủ công. Actor áp dụng cho mọi job.

## Một bộ tài liệu và một bộ contract hiện hành

Nội dung ở nguồn chính theo [chỉ mục](../README.md). Các tài liệu cũ đã đối chiếu và xóa; quyết định đã thay thế tra qua Git. Không giữ đặc tả của phương án không dùng hoặc kế hoạch tự mở lại phương án đó.

Version schema/API/event được khai báo ở [contracts](../../contracts/README.md), chỉ phục vụ tương thích giao tiếp. Contract hiện còn là bản nháp trước S1. Không tăng số version tài liệu hay tạo bộ tài liệu song song mỗi lần điều chỉnh.

## Luồng phải ghép nối được

MCP request → kiểm tool/input/defaults/targets/budget/dependency → ApprovedTask ghim manifest → sandbox → collector/parser → ResultEnvelope → ingestion/metadata/outbox → graph/query/UI.

Nghiệm thu yêu cầu schema thống nhất, fixture đúng/sai, clean/upgrade DB, registry/adapter conformance và truy nguyên actor/evidence. Các kiểm tra này không đồng nghĩa nghiệm thu MVP chạy thật.

## Điều kiện chưa đạt trước cổng S1

| Nội dung | Nguồn chi tiết | Task |
| --- | --- | --- |
| Seed reference; hash/idempotency; partial/late/cancel | [Dữ liệu](../living/dac-ta-ky-thuat/05-du-lieu-api-su-kien.md) | S1.1/S1.2 |
| Outbox/revision chịu rollback và commit đảo thứ tự | [Graph](../../contracts/graph/model.md#c04--thứ-tự-công-bố-đã-khóa-ở-s13) | S1.3 |
| ModelClient round-trip, severity fallback | [Interface](../../contracts/interfaces/README.md#phần-cần-khóa-của-modelclient-và-severity--c07) | S1.4 |
| Input schema tool và nguồn gốc actor | [Adapter](../living/dac-ta-ky-thuat/04-module-ket-noi-oss.md#contract-tool-và-actor--c05-đã-khóa-s15a) | S1.5 |
| Chuyển cấu hình/campaign đã lưu bằng contract cũ | Đã bỏ: gộp thành [baseline](../../contracts/README.md#dữ-liệu-và-migration) theo quyết định chủ sản phẩm 2026-11-24 (chưa có dữ liệu thật) | S1.6 (bỏ) |

Các mục trên đã được đưa vào nguồn hiện hành, chưa phải đã implement/kiểm xong. Không coi việc xóa tài liệu cũ là đóng các lỗi contract.
