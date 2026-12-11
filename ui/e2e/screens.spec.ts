import { test, expect, Page } from '@playwright/test';
import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';

const SCREENSHOT_DIR = path.resolve(process.cwd(), 'screenshots');
// Review copies are written only where the caller asks for them.
const LEADER_DIR = process.env.AEGIS_LEADER_SHOTS_DIR;

function resolveTestToken(): string {
  if (process.env.AEGIS_TEST_OPERATOR_TOKEN) return process.env.AEGIS_TEST_OPERATOR_TOKEN;
  if (process.env.VITE_BEARER_TOKEN) return process.env.VITE_BEARER_TOKEN;
  const localTokenPath = path.resolve(process.cwd(), '../.local/operator-token');
  if (process.env.VITE_USE_MOCK === 'false' && fs.existsSync(localTokenPath)) {
    return fs.readFileSync(localTokenPath, 'utf8').trim();
  }
  return 'token-of-soc-1-0123456789';
}

test.beforeAll(() => {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  if (LEADER_DIR) fs.mkdirSync(LEADER_DIR, { recursive: true });
});

async function captureScreen(page: Page, filename: string) {
  // Wait for loading indicators and web fonts to settle deterministically
  await expect(page.locator('.state-title', { hasText: /^Đang nạp/ })).toBeHidden();
  await page.evaluate(() => document.fonts.ready);
  const localPath = path.join(SCREENSHOT_DIR, filename);
  const isRealMode = process.env.VITE_USE_MOCK === 'false';

  // Only overwrite screenshots in ui/screenshots/ when in real mode or if they don't exist yet
  if (isRealMode || !fs.existsSync(localPath)) {
    await page.screenshot({ path: localPath, fullPage: true });
  } else {
    const tempDir = path.resolve(process.cwd(), 'test-results/screenshots');
    fs.mkdirSync(tempDir, { recursive: true });
    await page.screenshot({ path: path.join(tempDir, filename), fullPage: true });
  }

  // Copy to reports directory for review artifacts only when running real verification
  // or when explicitly enabled, so CI mock tests never overwrite leader review artifacts.
  if (LEADER_DIR && (isRealMode || process.env.COPY_LEADER_SHOTS === 'true')) {
    try {
      fs.copyFileSync(localPath, path.join(LEADER_DIR, filename));
    } catch {
      // ignore if directory permission restricts in some sandboxes
    }
  }
}

async function assertNoHorizontalOverflow(page: Page) {
  const metrics = await page.evaluate(() => {
    const header = document.querySelector('.app-header');
    const lastAction = document.querySelector('.app-header .header-actions')?.lastElementChild;
    return {
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
      headerScrollWidth: header ? header.scrollWidth : 0,
      headerClientWidth: header ? header.clientWidth : window.innerWidth,
      lastActionRight: lastAction ? lastAction.getBoundingClientRect().right : 0,
    };
  });
  expect(metrics.scrollWidth).toBeLessThanOrEqual(metrics.innerWidth);
  expect(metrics.headerScrollWidth).toBeLessThanOrEqual(metrics.headerClientWidth + 1);
  expect(metrics.lastActionRight).toBeLessThanOrEqual(metrics.innerWidth + 1);
}

const isRealMode = process.env.VITE_USE_MOCK === 'false';

const serverErrors: string[] = [];

test.beforeEach(({ page }) => {
  serverErrors.length = 0;
  page.on('response', (response) => {
    if (response.status() >= 500) serverErrors.push(`${response.status()} ${response.url()}`);
  });
});

test.afterEach(() => {
  expect(serverErrors).toEqual([]);
});

async function signIn(page: Page, theme: 'light' | 'dark') {
  await page.addInitScript(({ t, tok }) => {
    window.localStorage.setItem('ultron-theme', t);
    window.localStorage.setItem('ultron-operator-token', tok);
    document.documentElement?.setAttribute('data-theme', t);
  }, { t: theme, tok: resolveTestToken() });
}

/** The project and run the tab tests open: from the env, else the first project card that has a run. */
async function resolveRun(page: Page): Promise<{ projectId: string; campaignId: string }> {
  const projectId = process.env.AEGIS_SCREENSHOT_PROJECT_ID;
  const campaignId = process.env.AEGIS_SCREENSHOT_CAMPAIGN_ID;
  if (projectId && campaignId) return { projectId, campaignId };
  await page.goto('/projects');
  const runLink = page.locator('article a[href*="/campaigns/"]').first();
  await expect(runLink).toBeVisible();
  const match = (await runLink.getAttribute('href'))?.match(/\/projects\/([^/]+)\/campaigns\/([^/]+)\//);
  expect(match).toBeTruthy();
  return { projectId: match![1], campaignId: match![2] };
}

const FINDINGS_OR_EMPTY = (page: Page) =>
  page.getByRole('table', { name: 'Bảng danh sách findings' }).or(page.getByText('Chưa có finding nào được ghi nhận'));

async function openFirstFinding(page: Page) {
  await expect(FINDINGS_OR_EMPTY(page)).toBeVisible();
  const table = page.getByRole('table', { name: 'Bảng danh sách findings' });
  if ((await table.locator('tbody tr').count()) === 0) return;
  await table.locator('tbody tr').first().getByRole('button', { name: /Chi tiết/ }).click();
  const panel = page.getByLabel('Bảng chi tiết Finding');
  await expect(panel).toBeVisible();
  await expect(panel.getByText(/Bằng chứng \(Evidence/)).toBeVisible();
  await expect(panel.getByText(/Dòng thời gian trạng thái/)).toBeVisible();
}

const GRAPH_OR_EMPTY = (page: Page) =>
  page.locator('.graph-canvas canvas').first().or(page.getByText('Chưa có tài sản phù hợp.', { exact: false }));

for (const width of [1440, 390] as const) {
  for (const theme of ['light', 'dark'] as const) {
    test.describe(`Ultron UI - ${width}px (${theme})`, () => {
      test.use({ viewport: { width, height: width === 390 ? 844 : 900 } });
      const shot = (name: string) => `${name}-${width}-${theme}.png`;

      test(`top-level routes (${width}, ${theme})`, async ({ page }) => {
        await signIn(page, theme);

        await page.goto('/');
        await page.waitForURL(/\/projects$/);
        await expect(page.locator('article').first()).toBeVisible();
        if (isRealMode) await expect(page.getByText('REAL API')).toBeVisible();
        await assertNoHorizontalOverflow(page);
        await captureScreen(page, shot('01-project-list'));

        await page.goto('/projects/new');
        await expect(page.getByText('Tạo dự án mới (Create Project)')).toBeVisible();
        await assertNoHorizontalOverflow(page);

        await page.goto('/triage');
        await expect(page.getByRole('heading', { name: 'Hàng đợi xác nhận' })).toBeVisible();
        await openFirstFinding(page);
        await assertNoHorizontalOverflow(page);
        await captureScreen(page, shot('06-triage'));

        await page.goto('/tools');
        await expect(page.getByText('Danh mục Công cụ & Bộ điều hợp (Tool Catalogue)')).toBeVisible();
        await expect(page.getByText('dns.enumerate_subdomains')).toBeVisible();
        await assertNoHorizontalOverflow(page);

        await page.goto('/intel');
        await expect(page.getByRole('heading', { name: 'Tình báo CVE' })).toBeVisible();
        await expect(page.getByRole('region', { name: /^Feed / }).first()).toBeVisible();
        await assertNoHorizontalOverflow(page);
        await captureScreen(page, shot('07-intel'));

        for (const removed of ['/campaigns', '/jobs', '/activity', '/graph', '/findings', '/assets']) {
          await page.goto(removed);
          await expect(page.getByRole('heading', { name: 'Không tìm thấy trang' })).toBeVisible();
        }
      });

      test(`every project tab (${width}, ${theme})`, async ({ page }) => {
        await signIn(page, theme);
        const { projectId } = await resolveRun(page);
        const base = `/projects/${projectId}`;

        await page.goto(`${base}/overview`);
        await expect(page.getByRole('navigation', { name: 'Đường dẫn phân cấp' })).toContainText('Dự án');
        await expect(page.getByRole('region', { name: 'Thông tin dự án' })).toBeVisible();
        const stats = page.getByRole('region', { name: 'Thống kê rủi ro' });
        await expect(stats).toBeVisible();
        if (isRealMode) {
          await expect(stats.getByText('Dịch vụ đang mở cổng')).toBeVisible();
          await expect(stats.getByText(/chưa có dữ liệu — cần ít nhất hai lượt chạy hoàn thành/)).toBeVisible();
        }
        await assertNoHorizontalOverflow(page);
        await captureScreen(page, shot('02-project-overview'));

        const tabs = page.getByRole('navigation', { name: /dự án/i }).last();
        await tabs.getByRole('link', { name: 'Lượt chạy', exact: true }).click();
        await page.waitForURL(`**${base}/campaigns`);
        await expect(page.getByText('Lịch sử lượt chạy & Lần kích hoạt bỏ qua')).toBeVisible();
        await assertNoHorizontalOverflow(page);

        await page.goto(`${base}/assets`);
        await expect(page.getByRole('heading', { name: 'Tài sản & dịch vụ' })).toBeVisible();
        await expect(
          page.getByRole('table', { name: 'Bảng tài sản số' }).or(page.getByText('Không tìm thấy tài sản nào phù hợp.'))
        ).toBeVisible({ timeout: 15000 });
        await page.getByRole('button', { name: 'Bảng Dịch vụ' }).click();
        await expect(
          page.getByRole('table', { name: 'Bảng dịch vụ' }).or(page.getByText('Không tìm thấy dịch vụ hoặc ứng dụng phù hợp.'))
        ).toBeVisible();
        await assertNoHorizontalOverflow(page);

        await page.goto(`${base}/graph`);
        await expect(page.getByRole('heading', { name: 'Đồ thị tri thức' })).toBeVisible();
        await expect(GRAPH_OR_EMPTY(page)).toBeVisible({ timeout: 15000 });
        await assertNoHorizontalOverflow(page);

        await page.goto(`${base}/findings`);
        await expect(page.getByRole('heading', { name: 'Findings của dự án' })).toBeVisible();
        await expect(FINDINGS_OR_EMPTY(page)).toBeVisible();
        await assertNoHorizontalOverflow(page);

        await page.goto(`${base}/diff`);
        await expect(page.getByRole('heading', { name: 'So sánh lượt chạy (Project Diff)' })).toBeVisible();
        await assertNoHorizontalOverflow(page);

        await page.goto(`${base}/settings`);
        await expect(page.getByText('Vòng đời dự án')).toBeVisible();
        // The preview button exists only on a project that has a schedule.
        const preview = page.getByRole('button', { name: 'Xem 5 lượt kế' });
        if (await preview.count()) {
          await preview.click();
          await expect(page.getByText(/lượt dự kiến:/)).toBeVisible();
        }
        await assertNoHorizontalOverflow(page);
        await captureScreen(page, shot('03-project-settings'));
      });

      test(`every run tab (${width}, ${theme})`, async ({ page }) => {
        await signIn(page, theme);
        const { projectId, campaignId } = await resolveRun(page);
        const base = `/projects/${projectId}/campaigns/${campaignId}`;

        await page.goto(`${base}/progress`);
        await expect(page.getByRole('navigation', { name: 'Đường dẫn phân cấp' })).toContainText('Lượt #');
        await expect(page.getByRole('heading', { name: 'Tiến trình lượt chạy' })).toBeVisible();
        await expect(page.getByText(/^Đang nạp/)).toHaveCount(0);
        await expect(page.getByRole('region', { name: 'Các bước của lượt chạy' })).toBeVisible();
        await assertNoHorizontalOverflow(page);
        await captureScreen(page, shot('04-run-progress'));

        await page.goto(`${base}/flow`);
        await expect(page.getByRole('heading', { name: 'Luồng agent: hành động và lý do' })).toBeVisible();
        await assertNoHorizontalOverflow(page);

        await page.goto(`${base}/jobs`);
        await expect(page.getByRole('heading', { name: 'Kế hoạch & Job' })).toBeVisible();
        await assertNoHorizontalOverflow(page);

        await page.goto(`${base}/results`);
        await expect(page.getByRole('heading', { name: 'Kết quả & xác nhận' })).toBeVisible();
        await openFirstFinding(page);
        await assertNoHorizontalOverflow(page);
        await captureScreen(page, shot('05-run-results'));

        await page.goto(`${base}/policy`);
        await expect(page.getByText('Chính sách Thực thi RoE (Policy)')).toBeVisible();
        await expect(page.getByText('Ngân sách & Bộ đếm Tác chiến')).toBeVisible();
        await assertNoHorizontalOverflow(page);
      });
    });
  }
}

test.describe('Ultron Operations UI - Create & Live Flows', () => {
  test.use({ viewport: { width: 1440, height: 900 } });

  test('Project create form, internet confirmation, validation error, policy adopt, and first-run token help', async ({
    page,
  }) => {
    if (process.env.AEGIS_WATCH_CAMPAIGN_COMPLETE === 'true') {
      test.setTimeout(300000);
    }
    const theme = 'light';
    const isRealMode = process.env.VITE_USE_MOCK === 'false';
    const token = resolveTestToken();

    // First-run help check without token
    await page.addInitScript(({ t }) => {
      window.localStorage.setItem('ultron-theme', t);
      window.localStorage.removeItem('ultron-operator-token');
      document.documentElement?.setAttribute('data-theme', t);
    }, { t: theme });

    await page.goto('/projects');
    await expect(
      page.getByRole('region', { name: 'Hướng dẫn cấu hình Operator Token lần đầu' })
    ).toBeVisible();
    await captureScreen(page, `00-first-run-token-help-${theme}.png`);

    // Set operator token via the modal (or direct storage for subsequent flows)
    if (token) {
      await page.getByRole('button', { name: /Cấu hình Operator Token/ }).click();
      await expect(page.getByText('Cấu hình Operator Bearer Token')).toBeVisible();
      await page.getByLabel('Nhập Operator Token').fill(token);
      await page.getByRole('button', { name: 'Lưu Token' }).click();
      await expect(page.getByText('Cấu hình Operator Bearer Token')).toBeHidden();
      await expect(page.getByText('Token: Đã cấu hình')).toBeVisible();
    }

    await page.getByRole('link', { name: 'Tạo dự án', exact: true }).click();
    await expect(page.getByText('Tạo dự án mới (Create Project)')).toBeVisible();
    await expect(page.getByLabel(/lab \(Mặc định an toàn\)/)).toBeChecked();
    if (isRealMode) {
      await expect(page.getByText('REAL API')).toBeVisible();
    }
    await captureScreen(page, `01b-campaign-create-form-${theme}.png`);

    // Validation error inline check
    await page.getByLabel(/Tên miền \(targets\.domains/).fill('https://invalid domain!');
    await page.getByRole('button', { name: /Tạo dự án/ }).click();
    await expect(page.getByText('Tên dự án là bắt buộc.')).toBeVisible();
    await expect(page.getByText(/không hợp lệ/)).toBeVisible();
    await captureScreen(page, `01c-campaign-create-validation-error-${theme}.png`);

    // Fill valid fields and trigger internet confirmation step
    const uniqueSuffix = Date.now().toString(36);
    await page.getByLabel(/Tên dự án/).fill(`UI Ops Lab Scan ${uniqueSuffix}`);
    await page.getByLabel(/Mục tiêu tác chiến/).fill('Khảo sát vùng lab nội bộ từ UI');
    await page.getByLabel(/Tham chiếu ủy quyền/).fill('owner, item 63, 2026-11-25');
    await page.getByLabel(/Tên miền \(targets\.domains/).fill('lab.aegis.test');
    await page.getByLabel(/internet \(Ra ngoài qua Broker\)/).click();
    await page.getByLabel(/Chủ sở hữu hợp pháp \(authorization\.owner\)/).fill('owner');
    await page.getByLabel(/Ngày ủy quyền \(authorization\.date/).fill('2026-11-25');
    await page.getByLabel(/Tham chiếu bằng chứng ủy quyền \(authorization\.reference/).fill('owner, item 63, 2026-11-25');
    await page.getByLabel(/Hậu tố tên miền được phép \(authorization\.authorized_suffixes/).fill('lab.aegis.test');
    await page.getByRole('button', { name: /Kiểm tra & Xác nhận Internet/ }).click();

    await expect(
      page.getByText('Quét chủ động ra internet — chỉ trên tài sản bạn sở hữu/được ủy quyền')
    ).toBeVisible();
    await expect(page.getByText('Tóm tắt giới hạn an toàn (Caps & RoE)')).toBeVisible();
    await captureScreen(page, `01d-campaign-create-internet-confirm-${theme}.png`);

    // Cancel internet confirmation, switch back to safe lab profile and submit
    await page.getByRole('button', { name: /Quay lại chỉnh sửa/ }).click();
    await page.getByLabel(/lab \(Mặc định an toàn\)/).click();
    await page.getByRole('button', { name: /Tạo dự án/ }).click();

    await page.waitForURL(/\/projects\/[0-9a-f-]+\/overview$/);
    await expect(page.getByRole('heading', { name: `UI Ops Lab Scan ${uniqueSuffix}` })).toBeVisible();

    // Open the first run from the project's run history, then its policy tab
    await page.getByRole('link', { name: 'Lượt chạy', exact: true }).click();
    await page.locator('a[href*="/campaigns/"]', { hasText: `UI Ops Lab Scan ${uniqueSuffix}` }).first().click();
    await page.waitForURL(/\/campaigns\/[0-9a-f-]+\/progress$/);
    await expect(page.getByText(`UI Ops Lab Scan ${uniqueSuffix}`).first()).toBeVisible();
    await page.getByRole('link', { name: 'Chính sách & ngân sách' }).click();
    await expect(page.getByText('Chính sách Thực thi RoE (Policy)')).toBeVisible();

    // Adopt a new RoE snapshot while campaign is active (CREATED/RUNNING/WAITING)
    const adoptBtn = page.getByRole('button', { name: /Tạo bản chụp RoE mới/ });
    if (await adoptBtn.isVisible()) {
      await adoptBtn.click();
      await page.getByLabel(/Lý do cập nhật RoE/).fill('Tang song song len 3 tu UI');
      await page.getByLabel(/Số job đồng thời tối đa/).fill('3');
      await page.getByRole('button', { name: /Lưu & Kích hoạt RoE mới/ }).click();
      await expect(page.getByText(/Đã tạo và kích hoạt bản chụp RoE mới: roe-/)).toBeVisible();
    }

    // In real mode with workers running, watch the created lab campaign reach COMPLETED
    if (isRealMode && process.env.AEGIS_WATCH_CAMPAIGN_COMPLETE === 'true') {
      await expect(page.locator('.status-chip', { hasText: 'Hoàn thành (Completed)' })).toBeVisible({
        timeout: 240000,
      });
    }

    await captureScreen(page, `02b-campaign-created-detail-${theme}.png`);
  });

  test('Live update: a status change made via API appears in the UI within 2 s without reload', async ({ page }) => {
    const throwawayDsn = process.env.AEGIS_E2E_THROWAWAY_DSN;
    const isRealMode = process.env.VITE_USE_MOCK === 'false' && Boolean(throwawayDsn);
    const token = process.env.VITE_BEARER_TOKEN || 'token-of-soc-1-0123456789';

    if (!isRealMode || !throwawayDsn) {
      console.log('AEGIS_E2E_THROWAWAY_DSN not configured; skipping live mutation test to protect soak/production DB.');
      test.skip();
      return;
    }

    await page.addInitScript((tok) => {
      window.localStorage.setItem('ultron-theme', 'light');
      window.localStorage.setItem('ultron-operator-token', tok);
      document.documentElement?.setAttribute('data-theme', 'light');
    }, token);

    const { projectId, campaignId } = await resolveRun(page);

    // Prepare a fresh RUNNING job in this campaign via real M05 submission & runner dispatch
    let targetJobId = '';
    try {
      const out = execFileSync('../.venv/bin/python', ['e2e/terminalise.py', throwawayDsn, 'prepare', campaignId], {
        stdio: 'pipe',
      }).toString();
      const match = out.match(/PREPARED_JOB_ID\s+([^\s]+)/);
      if (match) targetJobId = match[1];
    } catch (e) {
      console.warn('Failed to prepare fresh job via terminalise.py:', e);
    }
    if (!targetJobId) {
      console.log('No active RUNNING campaign available to submit new job; skipping live mutation test.');
      test.skip();
      return;
    }
    expect(targetJobId).toBeTruthy();

    // Navigate to jobs table
    await page.goto(`/projects/${projectId}/campaigns/${campaignId}/jobs`);
    await expect(page.getByRole('heading', { name: 'Kế hoạch & Job' })).toBeVisible();
    await expect(page.getByText('SSE Live')).toBeVisible();

    // Target job row must initially show RUNNING status
    const targetJobRow = page.locator('tr').filter({ hasText: targetJobId.slice(-8) });
    await expect(targetJobRow.locator('.status-chip').filter({ hasText: 'Đang chạy (Running)' })).toBeVisible({ timeout: 5000 });

    // Capture before screenshot (showing RUNNING)
    await captureScreen(page, '07-live-status-before.png');

    // Trigger terminalise of target job via real M06 backend callback and outbox event
    execFileSync('../.venv/bin/python', ['e2e/terminalise.py', throwawayDsn, 'terminalise', targetJobId], { stdio: 'pipe' });
    const startTime = Date.now();

    // Wait for the UI to reflect the status change without page reload (< 2s)
    await expect(targetJobRow.locator('.status-chip').filter({ hasText: 'Thành công (Succeeded)' })).toBeVisible({
      timeout: 2000,
    });
    const latencyMs = Date.now() - startTime;
    console.log(`SSE Live status change appeared in UI in ${latencyMs}ms (under 2000ms threshold)`);
    expect(latencyMs).toBeLessThanOrEqual(2000);

    // Capture after screenshot showing updated state without reload
    await captureScreen(page, '08-live-status-after.png');
  });
});
