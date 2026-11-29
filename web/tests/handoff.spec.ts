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
    await pageA.locator('input[type="checkbox"]').first().check();
    await pageA
      .getByPlaceholder('What does this finding support in your assessment?')
      .fill('Anomalous ASN login observed.');
    await pageA.getByRole('button', { name: 'Publish handoff' }).last().click();
    await expect(pageA.getByText('Published handoff revision 1.')).toBeVisible();

    // 2. Analyst B signs in, opens My cases, reads the deep link, reloads, and acknowledges rev 1
    await signInViaKeycloak(pageB, 'analyst-b', 'analyst-b-pass');
    await pageB.getByRole('link', { name: new RegExp(caseTitle) }).click();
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
    await pageA.locator('input[type="checkbox"]').first().check();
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
