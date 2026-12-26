import http from 'node:http'
import { expect, test } from '@playwright/test'

test('full flow: create target -> authorize -> import OpenAPI -> scan -> view finding -> export report', async ({
  page,
}) => {
  // Spin up a tiny local HTTP target inside the test so the scan hits a real local server.
  const mockServer = http.createServer((req, res) => {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      Server: 'PlaywrightMock/1.0',
    })
    res.end(JSON.stringify({ ok: true, path: req.url }))
  })
  await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', () => resolve()))
  const address = mockServer.address()
  const port = typeof address === 'object' && address ? address.port : 0
  const mockUrl = `http://127.0.0.1:${port}`

  try {
    // 1. Navigate to Targets and ensure a project exists, then create target.
    await page.goto('/targets')
    const projectSelect = page.locator('#target-project')
    const optionCount = await projectSelect.locator('option').count()
    const firstOptionVal = await projectSelect.locator('option').first().getAttribute('value')
    if (optionCount === 0 || !firstOptionVal) {
      await page.getByRole('button', { name: /New project/i }).click()
      await page.locator('#new-project-name').fill('E2E Project')
      await page.getByRole('button', { name: /Create project/i }).click()
    }

    const targetName = `E2E Target ${Date.now()}`
    await page.locator('#target-name').fill(targetName)
    await page.locator('#target-base-url').fill(mockUrl)
    await page.getByRole('button', { name: /Create target/i }).click()

    await expect(page).toHaveURL(/\/targets\/[0-9a-f-]+$/i)

    // 2. Authorize target
    await page.getByLabel(/I own this API or have written permission to test it/i).check()
    await page.getByRole('button', { name: /Authorize target/i }).click()
    await expect(page.getByRole('main').getByText(/Target authorized for scanning/i)).toBeVisible()

    // 3. Import OpenAPI fixture
    const openapiFixture = JSON.stringify({
      openapi: '3.0.3',
      info: { title: 'E2E API', version: '1.0.0' },
      servers: [{ url: mockUrl }],
      paths: {
        '/health': {
          get: { summary: 'Health', security: [], responses: { '200': { description: 'OK' } } },
        },
      },
    })
    await page.locator('input[type="file"][accept*=".json"]').setInputFiles({
      name: 'e2e-openapi.json',
      mimeType: 'application/json',
      buffer: Buffer.from(openapiFixture, 'utf-8'),
    })
    await expect(page.getByText(/Imported openapi-3\.0\.3/i)).toBeVisible()

    // 4. Launch New Scan wizard with safe checks
    await page.getByRole('button', { name: /New Scan/i }).click()
    await expect(page).toHaveURL(/\/scans\/new/)
    await page.getByRole('button', { name: /^Next$/i }).click() // Step 1 -> 2
    await page.getByRole('button', { name: /^Next$/i }).click() // Step 2 -> 3
    await page.getByRole('button', { name: /^Next$/i }).click() // Step 3 -> 4
    await page.getByRole('button', { name: /Start scan/i }).click()

    await expect(page).toHaveURL(/\/scans\/[0-9a-f-]+$/i)
    await expect(page.getByRole('button', { name: /Results/i })).toBeVisible({ timeout: 30_000 })

    // 5. View a finding
    await page.getByRole('button', { name: /Results/i }).click()
    const inspectLink = page.getByRole('link', { name: /Inspect/i }).first()
    await expect(inspectLink).toBeVisible({ timeout: 15_000 })
    await inspectLink.click()
    await expect(page).toHaveURL(/\/findings\/[0-9a-f-]+$/i)
    await expect(page.getByText(/Evidence/i)).toBeVisible()

    // 6. Export a report (HTML)
    await page.goto('/reports')
    await page.locator('#rep-format-select').selectOption('html')
    await page.getByRole('button', { name: /Generate report/i }).click()
    await expect(page.getByRole('button', { name: /Download HTML/i })).toBeVisible()
  } finally {
    await new Promise<void>((resolve) => mockServer.close(() => resolve()))
  }
})
