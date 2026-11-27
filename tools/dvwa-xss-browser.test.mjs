import test from 'node:test';
import assert from 'node:assert/strict';
import { parseInputs } from './dvwa-xss-browser.mjs';
const base=['--u','http://192.168.189.128/dvwa/','--expected-security','low','--output','out.json','--authorize-lab','--active'];
const env={VULNORA_SESSION_COOKIE:'PHPSESSID=fixture-token; security=low'};
test('accept approved private lab with matching cookie',()=>{
  const result=parseInputs(base,env);
  assert.equal(result.level,'low'); assert.equal(result.cookies.PHPSESSID,'fixture-token');
});
test('fail closed without consent',()=>assert.throws(()=>parseInputs(base.filter(x=>x!=='--active'),env)));
test('reject non-private, wrong paths and mismatched security',()=>{
  for(const url of ['http://8.8.8.8/dvwa/','https://192.168.189.128/dvwa/','http://192.168.189.128/','http://localhost/dvwa/'])
    assert.throws(()=>parseInputs(base.map(v=>v==='http://192.168.189.128/dvwa/'?url:v),env));
  assert.throws(()=>parseInputs(base,{VULNORA_SESSION_COOKIE:'PHPSESSID=a; security=high'}));
});
