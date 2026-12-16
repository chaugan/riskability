// Offline wheel and keyboard regression. Run with Playwright available on NODE_PATH.
// The page contains no Splunk session or network requests.
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');
const assets = path.resolve(__dirname, '../app/riskability/appserver/static');

async function run() {
    const browser = await chromium.launch({headless:true});
    try {
        const page = await browser.newPage({viewport:{width:1366,height:768},offline:true});
        await page.setContent('<!doctype html><html class="rk-view"><body style="height:4500px"><div id="rk-routes"></div></body></html>');
        for (const file of ['application.css','riskability_routes.css','riskability_exceptions.css']) {
            await page.addStyleTag({path:path.join(assets,file)});
        }
        const offset = () => page.evaluate(()=>window.scrollY);
        async function wheel(x,y) {
            await page.mouse.move(x,y);
            await page.mouse.wheel(0,800);
            await page.waitForTimeout(100);
        }
        async function open() {
            await page.evaluate(()=>{
                const dialog=document.createElement('dialog');
                dialog.className='rr-picker';
                dialog.innerHTML='<button>Close</button><div class="rrx-grid"><div style="height:2400px">Inventory</div></div>';
                dialog.onclose=()=>dialog.remove();
                document.body.appendChild(dialog);
                dialog.showModal();
            });
        }
        await page.evaluate(()=>window.scrollTo(0,500));
        await open();
        const grid=page.locator('.rrx-grid');
        await wheel(680,380);
        assert.ok(await grid.evaluate(e=>e.scrollTop)>0,'inventory should scroll');
        await grid.evaluate(e=>e.scrollTop=e.scrollHeight);
        await wheel(680,380);
        await wheel(2,2);
        await page.keyboard.press('PageDown');
        await page.waitForTimeout(200);
        assert.equal(await offset(),500,'wheel and PageDown must stay inside the dialog');
        await page.keyboard.press('Escape');
        await page.locator('dialog').waitFor({state:'detached'});
        assert.equal(await offset(),500,'Escape preserves the original scroll position');
        await wheel(2,2);
        assert.ok(await offset()>500,'page should scroll after closing');

        await page.evaluate(()=>{
            document.getElementById('rk-routes').className='rr-big';
            window.scrollTo(0,500);
        });
        await open();
        await page.evaluate(()=>document.querySelector('dialog').close());
        await page.locator('dialog').waitFor({state:'detached'});
        assert.equal(await page.evaluate(()=>getComputedStyle(document.documentElement).overflowY),'hidden');
        await page.evaluate(()=>{
            document.getElementById('rk-routes').className='';
            const overlay=document.createElement('div');
            overlay.className='rk-exc-overlay';
            overlay.innerHTML='<div class="rk-exc-dialog" style="height:2600px"></div>';
            document.body.appendChild(overlay);
        });
        await wheel(500,350);
        const overlay=page.locator('.rk-exc-overlay');
        assert.ok(await overlay.evaluate(e=>e.scrollTop)>0);
        await overlay.evaluate(e=>e.scrollTop=e.scrollHeight);
        await wheel(500,350);
        assert.equal(await offset(),500,'exception overlay must not scroll the dashboard');
        await overlay.evaluate(e=>e.remove());
        await wheel(2,2);
        assert.ok(await offset()>500,'last overlay removal releases scrolling');
        console.log('Dialog scroll checks passed');
    } finally {await browser.close();}
}
run().catch(e=>{console.error(e);process.exitCode=1;});
