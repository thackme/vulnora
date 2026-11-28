#!/usr/bin/env node
// Vulnora browser-side XSS proof for isolated DVWA only.
// Browser automation is kept optional and separate from Go's HTTP crawler.
import { randomBytes, createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import net from 'node:net';

export function parseInputs(argv, env = process.env) {
  const flags = {};
  for (let i=0; i<argv.length; i++) {
    const k=argv[i];
    if (!k.startsWith('--') || flags[k] !== undefined) throw new Error('invalid or repeated option');
    if (k === '--authorize-lab' || k === '--active') flags[k]=true;
    else { if (i+1>=argv.length || argv[i+1].startsWith('--')) throw new Error('missing option value: '+k); flags[k]=argv[++i]; }
  }
  const allowed=new Set(['--u','--expected-security','--cookie-env','--output','--authorize-lab','--active']);
  for (const key of Object.keys(flags)) if (!allowed.has(key)) throw new Error('unknown option: '+key);
  if (!flags['--authorize-lab'] || !flags['--active']) throw new Error('explicit --authorize-lab --active required');
  const u=new URL(flags['--u']||'');
  if (u.protocol!=='http:' || u.pathname!=='/dvwa/' || u.search || u.hash || u.username || u.password) throw new Error('target must be plain HTTP /dvwa/ root');
  if (net.isIP(u.hostname)!==4) throw new Error('literal private IPv4 address required');
  const oct=u.hostname.split('.').map(Number);
  if (!(oct[0]===10 || oct[0]===127 || (oct[0]===192 && oct[1]===168) || (oct[0]===172 && oct[1]>=16 && oct[1]<=31))) throw new Error('private IPv4 or loopback only');
  if (u.port && u.port!=='80' && u.port!=='8080' && oct[0]!==127) throw new Error('private lab uses port 80/8080');
  const level=flags['--expected-security'];
  if (level!=='low' && level!=='high') throw new Error('expected-security must be low or high');
  const envName=flags['--cookie-env']||'VULNORA_SESSION_COOKIE';
  if (!/^[A-Za-z_][A-Za-z_0-9]{0,127}$/.test(envName)) throw new Error('invalid cookie env name');
  const cookie=env[envName]||'';
  if (!cookie || cookie.length>4096 || /[\r\n\x00]/.test(cookie)) throw new Error('missing or invalid cookie');
  const cookies={};
  for (const item of cookie.split(';')) {
    const at=item.indexOf('=');
    if (at<=0) throw new Error('invalid cookie format');
    const name=item.slice(0,at).trim(), value=item.slice(at+1).trim();
    if (!/^[A-Za-z_][A-Za-z_0-9]{0,127}$/.test(name) || !value || cookies[name]) throw new Error('invalid cookie values');
    cookies[name]=value;
  }
  if (!cookies.PHPSESSID || cookies.security!==level) throw new Error('PHPSESSID and matching security cookie required');
  if (!flags['--output']) throw new Error('--output required');
  return {root:u,level,cookies,output:flags['--output']};
}

function validateSecurityHTML(body, level) {
  const logout=/href\s*=\s*["'][^"']*logout\.php["']/i.test(body);
  const found=body.match(/Security\s*Level\s*:\s*(?:<[^>]+>\s*)*(low|medium|high|impossible)\b/i);
  return logout && found?.[1]?.toLowerCase()===level;
}

export async function run(options, loader = () => import('playwright')) {
  const {root,level,cookies}=options;
  let browser;
  const report={target:root.href,status:'inconclusive',assessment:'inconclusive',authentication:'unverified',security_level:level,security_verified_before:false,security_verified_after:false,endpoint:new URL('vulnerabilities/xss_r/',root).href,parameter:'name',evidence_origin:'automated_browser_playwright',probes:[],findings:[],reason:'',browser_requests:0,requests:0,note:'Playwright Chromium browser execution only. Fixed non-networking DOM marker. No payload bodies, cookies, or screenshots exported. Lab-only.'};
  try {
    const { chromium }=await loader();
    browser=await chromium.launch({headless:true});
    const context=await browser.newContext({serviceWorkers:'block',acceptDownloads:false,permissions:[],javaScriptEnabled:true});
    const page=await context.newPage();
    await context.addCookies(Object.entries(cookies).map(([name,value])=>({name,value,url:root.href,httpOnly:name==='PHPSESSID',sameSite:'Lax'})));
    // Block all external origins, mutating requests, and out-of-DVWA paths.
    let blocked=0;
    // Seven top-level navigations only: security pre/post, form preflight,
    // two clean baselines and two harmless DOM attribute probes. Block every
    // subresource, image, script download, frame, POST and off-origin request.
    // Aborted image loads still trigger the test's fixed onerror DOM mutation.
    await context.route('**/*',async route=>{
      const request=route.request();
      let u;
      try { u=new URL(request.url()); } catch { blocked++; await route.abort(); return; }
      const allowed=u.origin===root.origin && request.method()==='GET' &&
        request.isNavigationRequest() && request.frame()===page.mainFrame() &&
        (u.pathname==='/dvwa/security.php' || u.pathname==='/dvwa/vulnerabilities/xss_r/');
      if (!allowed || report.browser_requests>=7) {
        blocked++; await route.abort(); return;
      }
      report.browser_requests++;
      await route.continue();
    });
    async function nav(path) {
      report.requests++;
      if(report.requests>8) throw new Error('navigation request budget exceeded');
      const dest=new URL(path,root);
      if(dest.origin!==root.origin || !dest.pathname.startsWith('/dvwa/')) throw new Error('unexpected navigation target');
      const response=await page.goto(dest.href,{waitUntil:'domcontentloaded',timeout:12000});
      if(response?.status()!==200 || page.url().split('?')[0]!==dest.href.split('?')[0]) throw new Error('navigation failed or redirected');
      return await page.content();
    }
    if(!validateSecurityHTML(await nav('security.php'),level)) throw new Error('authentication or security preflight verification failed');
    report.authentication='authenticated_verified'; report.security_verified_before=true;
    const pageBody=await nav('vulnerabilities/xss_r/');
    if (!/<form\b/i.test(pageBody) || !/name\s*=\s*["']name["']/i.test(pageBody)) throw new Error('approved reflected name form not present');
    const rnd=randomBytes(8).toString('hex');
    const results=[];
    // Baseline and two independent markers ensure the probe response, not page defaults, caused mutation.
    const probes=[{name:'baseline',value:'VULNORA_BASE_'+rnd,marker:''},
      ...['a','b'].map(s=>{
        const marker='VULNORA_XSS_'+s.toUpperCase()+'_'+rnd;
        return {name:'dom_'+s,marker,value:`<img src="x" onerror="document.documentElement.setAttribute('data-vulnora-proof','${marker}')">`};
      }),{name:'baseline_repeat',value:'VULNORA_BASE_'+rnd,marker:''}];
    for(const probe of probes) {
      const url=new URL('vulnerabilities/xss_r/',root);
      url.searchParams.set('name',probe.value);
      await nav('vulnerabilities/xss_r/?'+url.searchParams.toString());
      await page.waitForTimeout(500);
      const observed=await page.evaluate(()=>document.documentElement.getAttribute('data-vulnora-proof'));
      const matched=probe.marker?observed===probe.marker:observed===null;
      results.push(matched);
      report.probes.push({name:probe.name,http_status:200,dom_marker_matched:matched,dom_marker_observed:observed!==null});
    }
    if(!validateSecurityHTML(await nav('security.php'),level)) throw new Error('authentication or security postflight verification failed');
    report.security_verified_after=true;
    report.status='completed';
    report.assessment=results.every(Boolean)?'confirmed_browser_xss_execution':'not_demonstrated';
    report.exploitability_assessment=results.every(Boolean)?'bounded_browser_dom_mutation_demonstrated':'not_demonstrated';
    report.reason=results.every(Boolean)?'two independent script-handler DOM markers observed; baseline and repeat did not contain marker':'configured markers did not establish repeatable browser execution; not proof of XSS immunity';
    if(results.every(Boolean)) report.findings.push({category:'Reflected XSS',status:'confirmed_in_approved_lab',affected_endpoint:report.endpoint,parameter:'name',severity:'unrated',evidence:'two independent event-handler DOM attribute markers observed by Chromium automation with clean baselines',exploitability:'bounded_browser_dom_mutation_demonstrated',limitations:'Confirms JavaScript execution only in the approved DVWA browser lab. No cookie access, data exfiltration, or impact beyond DOM mutation.',remediation:'Use context-sensitive output encoding and a restrictive Content Security Policy.'});
    if(blocked>0) report.note += ` Blocked ${blocked} out-of-scope or disallowed browser requests.`;
  } catch(e) {
    report.reason='Browser assessment incomplete: '+String(e.message||e).replace(/PHPSESSID=[^\s;]+/g,'PHPSESSID=[REDACTED]');
  } finally { if(browser) await browser.close(); }
  return report;
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  try {
    const opts=parseInputs(process.argv.slice(2));
    const result=await run(opts);
    await writeFile(opts.output,JSON.stringify(result,null,2)+'\n',{mode:0o600});
    console.log(`DVWA browser XSS: ${result.assessment} | browser navigations=${result.requests} | findings=${result.findings.length} | ${opts.output}`);
    if(result.status!=='completed') process.exitCode=1;
  } catch(e) { console.error('DVWA browser XSS: '+e.message); process.exitCode=2; }
}
