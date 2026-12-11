# Ultron Operations UI (G1.5b–G1.6)

Operations console for Ultron security orchestration, implementing Item #51 (Card G1.5b). Built with React 18, TypeScript, and Vite under `ui/`.

## Features & Screens

Navigation has four entries: Dự án (`/projects`, landing), Hàng đợi xác nhận (`/triage`), Công cụ (`/tools`), Tình báo CVE (`/intel`). Campaigns, jobs, activity, graph and findings are tabs inside a project or a run; the old top-level routes (`/campaigns`, `/jobs`, `/activity`, `/graph`, `/findings`, `/assets`) are removed without redirects.

1. **Projects (`/projects`, `/projects/new`)**
   - One card per project with the facts the API returns (current/latest run, next run and schedule, run count, spend to date, targets, authorization, labels); absent fields are shown as absent, never fabricated.
   - Create form (`POST /projects` + `Idempotency-Key`): targets, RoE (`network_profile` lab|internet, rate/connection caps, budget), structured authorization (owner, reference, date, authorized suffixes) required for internet, confirmation before an internet project. `max_agent_sessions` is omitted unless the operator sets it (API default); the form shows the minimum for the chosen capabilities.
   - Daily cost/token values are estimates from the per-run budget and the schedule; only the per-run budget is enforced, and it is shown next to the estimate.
   - First-run help when no operator token is configured; the token modal closes on Escape and traps focus.

2. **Project tabs (`/projects/:pid/{overview|campaigns|assets|graph|findings|diff|settings}`)**
   - Breadcrumb Dự án › project; context comes from the URL, so tabs have no project/campaign pickers (the diff tab keeps its two run selectors).
   - Graph and assets tabs use the graph explorer scoped to the project (`GET /graph`); findings use `GET /findings?project_id=`; diff compares two runs (`GET /projects/{id}/diff`).
   - Settings: target set (new version), schedule with preview, RoE and budget, pause/resume/close.

3. **Run tabs (`/projects/:pid/campaigns/:cid/{progress|flow|jobs|results|policy}`)**
   - Header with Tạm dừng (Pause), Tiếp tục (Resume), Hủy (Cancel), confirmation modal and idempotent requests; a run whose `project_id` differs from `:pid` is refused.
   - Progress: one timeline merging agent sessions, policy decisions (approved/denied, reason code), jobs and blockers (`GET /campaigns/{id}/activity`, `GET /jobs`), with SSE refresh that resumes from `Last-Event-ID` and coalesces refetches.
   - Flow and jobs: React Flow dependency graph and job table with wait reasons (`DEPENDENCY_PENDING`, `DEPENDENCY_FAILED`), retries and generations.
   - Results: findings of the run with assessment, verification evidence, history and operator transitions (reason required).
   - Policy: RoE snapshot and adoption (`POST /campaigns/{id}/policy`, non-terminal runs only), budget and counters.

4. **Hàng đợi xác nhận (`/triage`)**: findings from every project in CANDIDATE, CORROBORATED, VERIFIED or REGRESSED, waiting for an operator decision.

5. **Tình báo CVE (`/intel`)**: freshness of the vulnerability feeds (`GET /intel/status`).

6. **Tool Catalogue (`/tools`)**: registered tools and adapters, health status, Podman OCI sandbox specifications.

Errors show a short operator message (code, HTTP status, path, next action) with technical details collapsed; an error belongs to the view that failed (a graph error does not cover the service/asset tables).

### Discovery & CVE (G1.6)

- **Đồ thị tài sản:** IP → Service (port/protocol) → Application/công nghệ (product, version, CPE) → Vulnerability (CVE, CVSS, KEV, EPSS); cạnh có nhãn.
- **Bảng dịch vụ** (`ServiceTable`): host, port, protocol, product, version, CPE, số ứng viên CVE (số KEV).
- **Panel CVE** (`VulnerabilityPanel`): luôn ghi "Ứng viên (chưa xác minh)" — kết quả khớp CPE, không phải finding. Bấm dòng dịch vụ hoặc badge ứng viên/KEV đều mở panel.
- Đồ thị chỉ có node tài sản và cạnh tài sản↔tài sản (`GET /assets/{id}/graph`); ứng viên CVE đọc qua `GET /assets/{id}/vulnerabilities`.
- Ảnh chụp review chạy trên API thật, theme sáng và tối, 1440px và 390px.

## Design System & UX Standards

- Adheres to `DESIGN.md` tokens: `--bg`, `--surface`, `--ink`, `--muted`, `--line`, `--subtle`, `--accent`, `--success`, `--warning`, `--neutral`.
- Dense operations console layout with high-contrast typography (`IBM Plex Sans` + `JetBrains Mono`).
- Theme support: Light and Dark mode with live switching.
- Vietnamese labels for operational statuses and user interfaces.
- Zero hard-coded mock data in components; data is strictly loaded via the typed API client (`src/api/client.ts`).

## Environment Configuration

Configuration is managed via environment variables (create `.env` in `ui/` if overriding):

| Variable | Description | Default |
|---|---|---|
| `VITE_API_BASE` | Base URL of Ultron backend API | `http://127.0.0.1:8000/api/v2` |
| `VITE_USE_MOCK` | Enable contract fixture mock handlers (`true`/`false`) | `false` |
| `VITE_BEARER_TOKEN` | Bearer token for authenticated requests | (empty) |

By default (`VITE_USE_MOCK` unset or `false`), requests are sent directly to `VITE_API_BASE` using `fetch` with `Idempotency-Key` and `Authorization: Bearer <token>` headers, and mock handlers are excluded from the production bundle. Set `VITE_USE_MOCK=true` explicitly to use local mock fixtures.

## Getting Started

### Hướng dẫn Chạy thử (Walkthrough Guide)

Dành cho người vận hành khảo sát toàn diện giao diện Ultron Operations Console trên môi trường cục bộ:

#### 1. Khởi động Backend API & Ngăn xếp dịch vụ phụ trợ

```bash
# Khởi động PostgreSQL 18, Neo4j 2026.10, SeaweedFS, Temporal và uvicorn M26 API
make run-local

# (Tùy chọn) Dữ liệu mẫu chạy thật trên lab
make demo-g1        # chuỗi Subfinder → DNSx
make demo-g16c      # chuỗi port → service/version → ứng viên CVE (KEV/EPSS)
```

#### 2. Cấu hình Operator Token (Xác thực Người vận hành)

1. Khi `make run-local` hoàn tất, token người vận hành (Bearer token) sẽ được in ra terminal.
2. Mở giao diện Ultron tại `http://localhost:5173`.
3. Nhấp vào nút **Token: Chưa cấu hình** (hoặc **Cấu hình Token**) ở góc trên bên phải thanh tiêu đề.
4. Dán mã Bearer token và nhấn **Lưu Token**. Trạng thái sẽ chuyển sang **Token: Đã cấu hình** (lưu an toàn trong `localStorage`).

#### 3. Khởi chạy Giao diện Frontend

```bash
cd ui
npm install

# Chế độ Real API (mặc định, kết nối trực tiếp backend http://127.0.0.1:8000/api/v2)
VITE_API_BASE=http://127.0.0.1:8000/api/v2 \
  VITE_BEARER_TOKEN=$(cat ../.local/operator-token) npm run dev

# Hoặc chế độ Mock Mode (dữ liệu mẫu hợp đồng OpenAPI v2)
VITE_USE_MOCK=true npm run dev
```

#### 4. Khảo sát các màn hình chính

- **Dự án (`/projects`)**: mở một dự án để xem tổng quan, lượt chạy, tài sản, đồ thị, findings, so sánh và cài đặt.
- **Lượt chạy**: mở từ tab Lượt chạy; xem tiến trình, luồng agent, jobs, kết quả & xác nhận, chính sách.
- **Hàng đợi xác nhận (`/triage`)** và **Tình báo CVE (`/intel`)**.
- **Danh mục Công cụ (`/tools`)**: trạng thái đăng ký M05, phiên bản OCI container sandbox và sức khỏe công cụ.

### Prerequisites

- Node.js >= 20.x
- npm >= 10.x

### Installation

```bash
cd ui
npm install
```

### Development Server

Runs Vite development server on port 3100:

```bash
npm run dev
```

### Build

Compiles TypeScript and bundles production assets into `dist/`:

```bash
npm run build
```

### Verification & Testing

From an isolated checkout, run `scripts/ci/local-verify.sh` at the repository root for the combined local regression checks. Browser tests run in mock mode. Both UI builds write to `ui/dist`.

- **Lint**: Run ESLint across all source files:
  ```bash
  npm run lint
  ```
- **Typecheck**: Verify TypeScript types with `--noEmit`:
  ```bash
  npm run typecheck
  ```
- **Unit Tests**: Run Vitest component and API client test suites:
  ```bash
  npm test
  ```
- **OpenAPI Codegen Check**: Verify generated TypeScript schema matches `contracts/api/openapi.v2.yaml`:
  ```bash
  npm run codegen:check
  ```
- **Re-generate Schema**:
  ```bash
  npm run codegen
  ```
- **End-to-End Tests & Screenshots**: Run Playwright suite to verify every route and tab and generate screenshots at 1440px and 390px in light and dark mode (mock by default; `VITE_USE_MOCK=false` + a real backend for real-API shots):
  ```bash
  npm run test:e2e
  ```
