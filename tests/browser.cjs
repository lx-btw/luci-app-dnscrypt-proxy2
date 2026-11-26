// Run against an authenticated disposable LuCI fixture. Restarts the service and leaves the configuration intact.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');

(async () => {
    const browser = await chromium.launch({
        executablePath: process.env.BROWSER_PATH || undefined,
        args: ['--disable-crashpad-for-testing', '--disable-dev-shm-usage', '--disable-gpu',
            ...(process.env.QEMU_BROWSER ? ['--no-zygote', '--js-flags=--jitless'] : [])]
    });
    try {
        const page = await browser.newPage({ ignoreHTTPSErrors: true });
        page.setDefaultTimeout(60000);
        page.on('pageerror', e => console.error(e.message));
        const url = process.env.LUCI_TEST_URL;
        assert.ok(url, 'Set LUCI_TEST_URL to the test router view');
        await page.goto(url, {waitUntil: 'domcontentloaded'});
        const login = page.locator('input[name="luci_password"]');
        if (await login.count()) {
            await login.fill(process.env.LUCI_TEST_PASSWORD || '');
            await page.getByRole('button', { name: 'Log in', exact: true }).click();
        }
        const button = name => page.getByRole('button', {name, exact: true});
        await button('Add resolver').waitFor();
        const resolverBoxes = page.locator('.dcp-table input[type="checkbox"]');
        const count = await resolverBoxes.count();
        assert.equal(await button('Save & Apply').isDisabled(), true);
        await page.getByText('Running', {exact:true}).waitFor();
        assert.equal(await button('Start').isDisabled(), true);
        assert.equal(await button('Restart').isEnabled(), true);
        assert.equal(await page.getByRole('switch', {name:'Start on boot', exact:true}).isEnabled(), true);
        await button('Stop').click();
        await page.getByText('Stop DNSCrypt Proxy?', {exact:true}).waitFor();
        await page.getByText(/clients may lose access to external DNS/).waitFor();
        await button('Cancel').click();
        assert.equal(await button('Stop service').isVisible(), false);
        assert.equal(await button('Stop').isEnabled(), true);
        await button('Add resolver').click();
        const endpoint = 'https://dns.example.org:8443/client/abc';
        const urlInput = page.getByLabel('DoH URL', {exact:true});
        const ipInput = page.getByLabel('Server IP (optional)', {exact:true});
        await urlInput.fill(endpoint);
        assert.equal(await page.getByLabel('Name', {exact:true}).inputValue(), 'dns.example.org');
        const preview = page.getByLabel('DNS stamp preview', {exact:true});
        const stamp = await preview.inputValue();
        assert.equal(stamp, 'sdns://AgAAAAAAAAAAAAAUZG5zLmV4YW1wbGUub3JnOjg0NDMLL2NsaWVudC9hYmM');
        await ipInput.fill('192.0.2.17:8443');
        assert.equal(await button('Add').isDisabled(), true);
        await ipInput.fill('192.0.2.17');
        const pinned = await preview.inputValue();
        assert.notEqual(pinned, stamp);
        assert.equal(await urlInput.inputValue(), endpoint);
        await button('Add').click();
        assert.equal(await resolverBoxes.count(), count + 1);
        const row = page.locator('.dcp-table tbody tr').filter({hasText:'dns.example.org'});
        await row.getByRole('checkbox').check();
        assert.equal(await button('Save & Apply').isEnabled(), true);
        await button('Restart').click();
        await page.getByText('DNSCrypt Proxy restarted. The DNS check passed.', {exact:true}).waitFor();
        await page.getByRole('button', {name:'Restart', exact:true, disabled:false}).waitFor();
        assert.equal(await row.getByRole('checkbox').isChecked(), true);
        assert.equal(await button('Save & Apply').isEnabled(), true);
        await row.getByRole('button', {name:'Edit', exact:true}).click();
        assert.equal(await urlInput.inputValue(), endpoint);
        assert.equal(await ipInput.inputValue(), '192.0.2.17');
        assert.equal(await preview.inputValue(), pinned);
        await button('Delete…').click();
        await button('Delete resolver').click();
        assert.equal(await resolverBoxes.count(), count);
        assert.equal(await button('Save & Apply').isDisabled(), true);

        const bootstrap = page.getByLabel('Bootstrap DNS servers');
        const listen = page.getByLabel('DNS listen addresses', { exact: true });
        const initialListen = await listen.inputValue();
        await listen.clear();
        assert.equal(await button('Save & Apply').isDisabled(), true);
        await listen.fill('[::1]:65536');
        assert.equal(await button('Save & Apply').isDisabled(), true);
        await listen.fill(initialListen);
        const strategy = page.getByLabel('Load-balancing strategy');
        const http3 = page.getByLabel('Enable HTTP/3 for DoH');
        const initialSettings = [await strategy.inputValue(), await bootstrap.inputValue(), await http3.isChecked()];
        const packagedBootstrap = '9.9.9.11:53, 8.8.8.8:53';
        assert.equal(await bootstrap.getAttribute('placeholder'), packagedBootstrap);
        assert.equal(await button('Use only').count(), 0);
        assert.equal(await button('Import WAN DNS').count(), 0);
        assert.doesNotMatch(await page.locator('#dcp-bootstrap-help').textContent(), /ignore_system_dns/);
        await bootstrap.clear();
        assert.equal(await button('Save & Apply').isEnabled(), !!initialSettings[1]);
        await button('Use package defaults').click();
        assert.equal(await bootstrap.inputValue(), packagedBootstrap);
        assert.equal(await button('Use package defaults').isDisabled(), true);
        assert.equal(await button('Save & Apply').isEnabled(), initialSettings[1] !== packagedBootstrap);
        await bootstrap.fill(initialSettings[1]);
        await strategy.selectOption('p<n>');
        await page.getByLabel('Resolver count').fill('4');
        await page.getByText('Randomly pick from the fastest N resolvers.').waitFor();
        await http3.setChecked(!initialSettings[2]);
        await bootstrap.fill('broken.example:53');
        assert.equal(await button('Save & Apply').isDisabled(), true);
        await bootstrap.fill('8.8.8.8, [2001:db8::53]:5353');
        await listen.fill('127.0.0.1:5353, [::1]:5353');
        assert.equal(await button('Save & Apply').isEnabled(), true);
        page.once('dialog', dialog => dialog.accept());
        await button('Discard changes').click();
        await button('Refresh').waitFor();
        assert.equal(await listen.inputValue(), initialListen);
        assert.deepEqual([await strategy.inputValue(), await bootstrap.inputValue(), await http3.isChecked()], initialSettings);

        await page.setViewportSize({ width: 390, height: 844 });
        await button('Add resolver').click();
        await button('DNS stamp').click();
        await page.getByLabel('Paste an existing DNS stamp').fill(stamp);
        assert.equal(await preview.inputValue(), stamp);
        assert.equal(await button('Add').isEnabled(), true);
        await button('Cancel').click();
        const overflow = await page.locator('.dcp').evaluate(node => node.scrollWidth - node.clientWidth);
        assert.ok(overflow <= 1, 'Resolver view must fit a mobile viewport');
        await button('Diagnostics').click();
        await page.getByLabel('Domain', {exact:true}).fill('diagnostics.example');
        await page.getByRole('combobox', {name:'Record type', exact:true}).selectOption('AAAA');
        await button('Run lookup').click();
        await page.getByText(/diagnostics\.example · AAAA ·/).waitFor();
        await page.getByText(/Router DNS \(127\.0\.0\.1:53\)/).waitFor();
        await button('Close').click();
        console.log('Browser draft workflow passed');
    } finally { await browser.close(); }
})().catch(error => {console.error(error); process.exitCode = 1;});
