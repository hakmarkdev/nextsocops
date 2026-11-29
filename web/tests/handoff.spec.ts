import { expect, test, type Page } from '@playwright/test';

async function signInViaKeycloak(page: Page, username: string, password: string) {
  await page.goto('/');
  await page.getByRole('link', { name: 'Sign in with OIDC' }).first().click();
  await page.locator('#username').fill(username);
  await page.locator('#password').fill(password);
  await page.locator('#kc-login').click();
  await expect(page.getByRole('heading', { name: 'Case Queue' })).toBeVisible();
}

test('two-analyst shift handoff, acknowledgment receipt, revision, and deep-link reload', async ({
  browser
}) => {
  const ctxA = await browser.newContext();
  const ctxB = await browser.newContext();
  const pageA = await ctxA.newPage();
  const pageB = await ctxB.newPage();

  try {
    // 1. Analyst A signs in, creates a case, assigns to Analyst B, adds a finding, and publishes rev 1
    await signInViaKeycloak(pageA, 'analyst-a', 'analyst-a-pass');
    await pageA.getByRole('button', { name: 'New case' }).click();
    const caseTitle = `E2E Shift Handoff ${Date.now()}`;
    await pageA.getByLabel('Title').fill(caseTitle);
    await pageA.getByLabel('Priority').selectOption('high');
    await pageA.getByRole('button', { name: 'Create' }).click();

    await expect(pageA.getByRole('heading', { name: caseTitle })).toBeVisible();
    const caseUrl = pageA.url();

    // Assign to Bob Patel (Analyst B)
    const assigneeSelect = pageA.getByLabel('Assignee');
    const bobOption = await assigneeSelect
      .locator('option', { hasText: 'Bob Patel' })
      .getAttribute('value');
    expect(bobOption).toBeTruthy();
    await assigneeSelect.selectOption(bobOption!);
    await pageA.getByRole('button', { name: 'Save' }).click();
    await expect(pageA.getByText('Assignee updated.')).toBeVisible();

    // Add and link a finding
    await pageA.getByRole('button', { name: 'Add finding' }).click();
    await pageA.getByLabel('Source label').fill('IdP Audit');
    await pageA.getByLabel('Summary (max 2,000 chars)').fill('Unusual sign-in from new ASN.');
    await pageA.getByRole('button', { name: 'Create & link finding' }).click();
    await expect(pageA.getByText('Finding created and linked.')).toBeVisible();

    // Publish handoff revision 1
    await pageA.getByRole('button', { name: 'Publish handoff' }).click();
    await pageA.getByLabel('Assessment').fill('Likely phishing credential reuse.');
    await pageA.getByLabel('Confidence rationale').fill('Correlated IdP alert.');
    await pageA.getByLabel('Next action').fill('Confirm sign-in legitimacy with user.');
    await pageA.getByRole('checkbox', { name: /IdP Audit/i }).check();
    await pageA
      .getByPlaceholder('What does this finding support in your assessment?')
      .fill('Anomalous ASN login observed.');
    await pageA.getByRole('button', { name: 'Publish handoff' }).last().click();
    await expect(pageA.getByText('Published handoff revision 1.')).toBeVisible();

    // 2. Analyst B signs in, opens My cases, reads the deep link, reloads, and acknowledges rev 1
    await signInViaKeycloak(pageB, 'analyst-b', 'analyst-b-pass');
    await pageB.getByRole('link', { name: new RegExp(caseTitle) }).click();
    await expect(pageB).toHaveURL(/\/cases\/[0-9a-f-]{36}$/);
    await expect(pageB.getByRole('heading', { name: caseTitle })).toBeVisible();
    await expect(pageB.getByText('Awaiting acknowledgment')).toBeVisible();

    // Deep-link reload survives cleanly via Axum SPA fallback
    await pageB.reload();
    await expect(pageB.getByRole('heading', { name: caseTitle })).toBeVisible();
    await pageB.getByRole('button', { name: 'Acknowledge revision 1' }).click();
    await expect(pageB.getByText('Acknowledged revision 1.')).toBeVisible();

    // 3. Analyst A reloads and sees the acknowledgment receipt, then publishes correction rev 2
    await pageA.goto(caseUrl);
    await expect(pageA.getByText('Acknowledged by Bob Patel')).toBeVisible();
    await pageA.getByRole('button', { name: 'Publish new revision' }).click();
    await pageA.getByLabel('Assessment').fill('Updated assessment with mailbox rule check.');
    await pageA.getByLabel('Confidence rationale').fill('Follow-up confirmation.');
    await pageA.getByLabel('Next action').fill('Audit external forwarding rule.');
    await pageA.getByRole('checkbox', { name: /IdP Audit/i }).check();
    await pageA
      .getByPlaceholder('What does this finding support in your assessment?')
      .fill('Re-cited IdP anomaly.');
    await pageA.getByRole('button', { name: 'Publish handoff' }).last().click();
    await expect(pageA.getByText('Published handoff revision 2.')).toBeVisible();
    await expect(pageA.getByText('Awaiting acknowledgment')).toBeVisible();
  } finally {
    await ctxA.close();
    await ctxB.close();
  }
});

test('409 stale-revision conflict preserves analyst draft and allows resubmission', async ({
  browser
}) => {
  const ctxA = await browser.newContext();
  const ctxB = await browser.newContext();
  const pageA = await ctxA.newPage();
  const pageB = await ctxB.newPage();

  try {
    await signInViaKeycloak(pageA, 'analyst-a', 'analyst-a-pass');
    await pageA.getByRole('button', { name: 'New case' }).click();
    const caseTitle = `E2E 409 Conflict ${Date.now()}`;
    await pageA.getByLabel('Title').fill(caseTitle);
    await pageA.getByLabel('Priority').selectOption('medium');
    await pageA.getByRole('button', { name: 'Create' }).click();
    await expect(pageA.getByRole('heading', { name: caseTitle })).toBeVisible();
    const caseUrl = pageA.url();

    const assigneeSelect = pageA.getByLabel('Assignee');
    const bobOption = await assigneeSelect
      .locator('option', { hasText: 'Bob Patel' })
      .getAttribute('value');
    expect(bobOption).toBeTruthy();
    await assigneeSelect.selectOption(bobOption!);
    await pageA.getByRole('button', { name: 'Save' }).click();
    await expect(pageA.getByText('Assignee updated.')).toBeVisible();

    await pageA.getByRole('button', { name: 'Add finding' }).click();
    await pageA.getByLabel('Source label').fill('IdP Audit');
    await pageA.getByLabel('Summary (max 2,000 chars)').fill('Concurrent handoff finding.');
    await pageA.getByRole('button', { name: 'Create & link finding' }).click();
    await expect(pageA.getByText('Finding created and linked.')).toBeVisible();

    // Analyst A starts drafting revision 1 (expected_revision = 0)
    await pageA.getByRole('button', { name: 'Publish handoff' }).click();
    const preservedAssessment = 'Analyst A draft preserved across 409 conflict.';
    await pageA.getByLabel('Assessment').fill(preservedAssessment);
    await pageA.getByLabel('Confidence rationale').fill('Initial triage correlation.');
    await pageA.getByLabel('Next action').fill('Verify host isolation.');
    await pageA.getByRole('checkbox', { name: /IdP Audit/i }).check();
    await pageA
      .getByPlaceholder('What does this finding support in your assessment?')
      .fill('IdP anomaly cited by Analyst A.');

    // Analyst B publishes revision 1 first on the same case
    await signInViaKeycloak(pageB, 'analyst-b', 'analyst-b-pass');
    await pageB.goto(caseUrl);
    await expect(pageB.getByRole('heading', { name: caseTitle })).toBeVisible();
    await pageB.getByRole('button', { name: 'Publish handoff' }).click();
    await pageB.getByLabel('Assessment').fill('Analyst B published rev 1 first.');
    await pageB.getByLabel('Confidence rationale').fill('Fast-path update.');
    await pageB.getByLabel('Next action').fill('Await review.');
    await pageB.getByRole('checkbox', { name: /IdP Audit/i }).check();
    await pageB
      .getByPlaceholder('What does this finding support in your assessment?')
      .fill('IdP anomaly cited by Analyst B.');
    await pageB.getByRole('button', { name: 'Publish handoff' }).last().click();
    await expect(pageB.getByText('Published handoff revision 1.')).toBeVisible();

    // Analyst A submits stale expected_revision = 0 -> triggers 409 conflict & draft recovery
    await pageA.getByRole('button', { name: 'Publish handoff' }).last().click();
    await expect(
      pageA.getByRole('alert').filter({ hasText: /Your draft was preserved/i })
    ).toBeVisible();
    await expect(pageA.getByLabel('Assessment')).toHaveValue(preservedAssessment);
    await expect(pageA.getByText('Revision 1', { exact: true })).toBeVisible();
    await expect(pageA.getByRole('heading', { name: /Draft Revision 2/i })).toBeVisible();

    // Resubmit recovered draft with fresh request_id and latest expected_revision = 1
    await pageA.getByRole('button', { name: 'Publish handoff' }).last().click();
    await expect(pageA.getByText('Published handoff revision 2.')).toBeVisible();
  } finally {
    await ctxA.close();
    await ctxB.close();
  }
});

test('unauthenticated case deep link prompts sign-in and invalid case UUID shows validation error', async ({
  page
}) => {
  await page.goto('/cases/c1000000-0000-4000-8000-000000000001');
  await expect(page.getByText(/Please.*sign in.*to view this case\./i)).toBeVisible();
  await expect(page.getByRole('link', { name: 'sign in', exact: true })).toHaveAttribute(
    'href',
    '/api/auth/login'
  );

  await signInViaKeycloak(page, 'analyst-a', 'analyst-a-pass');
  await page.goto('/cases/not-a-valid-uuid');
  await expect(
    page.getByRole('alert').filter({ hasText: 'Invalid case ID format.' })
  ).toBeVisible();
});

test('reader-1 sees SOC KPI strip, case details, and current assignee in read-only mode without mutation buttons', async ({
  browser
}) => {
  const ctxAnalyst = await browser.newContext();
  const ctxReader = await browser.newContext();
  const pageAnalyst = await ctxAnalyst.newPage();
  const pageReader = await ctxReader.newPage();

  try {
    // Ensure a case with an assigned analyst exists cleanly
    await signInViaKeycloak(pageAnalyst, 'analyst-a', 'analyst-a-pass');
    await pageAnalyst.getByRole('button', { name: 'New case' }).click();
    const caseTitle = `E2E Reader View ${Date.now()}`;
    await pageAnalyst.getByLabel('Title').fill(caseTitle);
    await pageAnalyst.getByLabel('Priority').selectOption('low');
    await pageAnalyst.getByRole('button', { name: 'Create' }).click();
    await expect(pageAnalyst.getByRole('heading', { name: caseTitle })).toBeVisible();

    const assigneeSelect = pageAnalyst.getByLabel('Assignee');
    const bobOption = await assigneeSelect
      .locator('option', { hasText: 'Bob Patel' })
      .getAttribute('value');
    expect(bobOption).toBeTruthy();
    await assigneeSelect.selectOption(bobOption!);
    await pageAnalyst.getByRole('button', { name: 'Save' }).click();
    await expect(pageAnalyst.getByText('Assignee updated.')).toBeVisible();

    // Reader signs in and inspects queue + SOC KPI strip
    await signInViaKeycloak(pageReader, 'reader-1', 'reader-1-pass');
    const kpiStrip = pageReader.getByRole('region', { name: 'SOC Telemetry and Handoff KPI' });
    await expect(kpiStrip).toBeVisible();
    await expect(kpiStrip.getByText('Findings Lake')).toBeVisible();
    await expect(kpiStrip.getByText('Handoffs Acknowledged')).toBeVisible();
    await expect(kpiStrip.getByText('KEV Investigations')).toBeVisible();

    // Reader has no queue mutation buttons
    await expect(pageReader.getByRole('button', { name: 'New case' })).toHaveCount(0);
    await expect(pageReader.getByRole('button', { name: 'Bulk ingest findings' })).toHaveCount(0);

    // Navigate via All team filter to the assigned case
    await pageReader.getByRole('button', { name: 'All team' }).click();
    await pageReader.getByRole('link', { name: new RegExp(caseTitle) }).click();
    await expect(pageReader.getByRole('heading', { name: caseTitle })).toBeVisible();
    await expect(pageReader.getByText(/Assignee:\s*Bob Patel/i)).toBeVisible();

    // Reader has no case/finding/investigation/handoff mutation controls
    await expect(pageReader.getByLabel('Assignee')).toHaveCount(0);
    await expect(pageReader.getByRole('button', { name: 'Save' })).toHaveCount(0);
    await expect(pageReader.getByRole('button', { name: /Close case|Reopen case/i })).toHaveCount(0);
    await expect(pageReader.getByRole('button', { name: 'Add finding' })).toHaveCount(0);
    await expect(pageReader.getByRole('button', { name: 'Detach' })).toHaveCount(0);
    await expect(pageReader.getByRole('button', { name: 'Run investigation' })).toHaveCount(0);
    await expect(
      pageReader.getByRole('button', { name: /Publish handoff|Publish new revision/i })
    ).toHaveCount(0);
  } finally {
    await ctxAnalyst.close();
    await ctxReader.close();
  }
});

test('analyst bulk-ingests SIEM findings, filters finding lake on case page, links finding, and previews deterministic CVE investigation query', async ({
  page
}) => {
  await signInViaKeycloak(page, 'analyst-a', 'analyst-a-pass');

  const uniqueToken = `E2E-BULK-${Date.now()}`;
  const bulkPayload = [
    {
      source_label: 'Bulk SIEM Sensor',
      observed_at: new Date().toISOString(),
      summary: `${uniqueToken} OpenSSH 9.6p1 SIGALRM pre-auth drop detected.`,
      source_reference: `SIEM-${uniqueToken}`,
      cve_id: 'cve-2024-6387'
    }
  ];

  await page.getByRole('button', { name: 'Bulk ingest findings' }).click();
  await expect(page.getByRole('dialog', { name: 'Bulk Ingest SIEM Findings' })).toBeVisible();
  await page.getByLabel('Findings JSON array').fill(JSON.stringify(bulkPayload, null, 2));
  await page.getByRole('button', { name: 'Ingest batch' }).click();
  await expect(
    page.getByRole('status').filter({ hasText: /Ingested 1 finding into (clickhouse|postgres)\./i })
  ).toBeVisible();

  // Create a fresh case and filter the finding lake to link the bulk-ingested finding
  await page.getByRole('button', { name: 'New case' }).click();
  const caseTitle = `E2E Bulk & Query Preview ${Date.now()}`;
  await page.getByLabel('Title').fill(caseTitle);
  await page.getByLabel('Priority').selectOption('high');
  await page.getByRole('button', { name: 'Create' }).click();
  await expect(page.getByRole('heading', { name: caseTitle })).toBeVisible();

  await page.getByLabel('Search findings by keyword').fill(uniqueToken);
  await page.getByLabel('Filter findings by CVE ID').fill('CVE-2024-6387');
  await page.getByRole('button', { name: 'Search' }).click();

  const existingSelect = page.getByLabel('Link existing team finding');
  await expect(existingSelect).toBeVisible();
  await expect(existingSelect.locator('option')).toHaveCount(2);
  const targetOption = await existingSelect
    .locator('option', { hasText: uniqueToken })
    .getAttribute('value');
  expect(targetOption).toBeTruthy();
  await existingSelect.selectOption(targetOption!);
  await page.getByRole('button', { name: 'Link', exact: true }).click();
  await expect(page.getByText('Finding linked to case.')).toBeVisible();
  await expect(
    page.getByText(`${uniqueToken} OpenSSH 9.6p1 SIGALRM pre-auth drop detected.`)
  ).toBeVisible();

  // Open AI investigation query approval modal and verify deterministic query preview
  await page.getByRole('button', { name: 'Run investigation' }).click();
  const invDialog = page.getByRole('dialog', { name: 'Approve Public Advisory Query' });
  await expect(invDialog).toBeVisible();
  await expect(invDialog.getByLabel('Public CVE ID')).toHaveValue('CVE-2024-6387');

  await invDialog.getByLabel('Product (controlled list)').selectOption('openssh');
  await expect(
    invDialog.getByText('CVE-2024-6387 OpenSSH security advisory affected fixed versions')
  ).toBeVisible();

  await invDialog.getByLabel('Advisory topic (controlled list)').selectOption('kev_exploitation');
  await expect(
    invDialog.getByText('CVE-2024-6387 OpenSSH CISA KEV active exploitation advisory')
  ).toBeVisible();

  await invDialog.getByRole('button', { name: 'Cancel' }).click();
  await expect(invDialog).toHaveCount(0);
});

test('case closure and reopening persist after a reload', async ({ page }) => {
  await signInViaKeycloak(page, 'analyst-a', 'analyst-a-pass');
  const title = `E2E Case Lifecycle ${Date.now()}`;
  await page.getByRole('button', { name: 'New case' }).click();
  await page.getByLabel('Title').fill(title);
  await page.getByRole('button', { name: 'Create', exact: true }).click();
  await expect(page.getByRole('heading', { name: title })).toBeVisible();

  await page.getByRole('button', { name: 'Close case' }).click();
  await expect(page.getByText('Case closed.', { exact: true })).toBeVisible();
  await page.reload();
  await page.getByRole('button', { name: 'Reopen case' }).click();
  await expect(page.getByText('Case reopened.', { exact: true })).toBeVisible();
  await page.reload();
  await expect(page.getByRole('button', { name: 'Close case' })).toBeVisible();
});
