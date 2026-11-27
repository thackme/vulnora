<?php
// Fixed synthetic controls only; no network, user input, real identities or credentials.
if (PHP_SAPI !== 'cli' || $argc !== 1) exit(2);
function review32($area,$ok,$evidence,$limitations,$remediation) {
    return ['area'=>$area,'status'=>$ok?'observed':'inconclusive','evidence'=>$evidence.($ok?'true':'false'),'limitations'=>$limitations,'remediation'=>$remediation];
}
function data32($json) {
    try { $v=json_decode($json,true,8,JSON_THROW_ON_ERROR); } catch (JsonException $e) { return false; }
    return is_array($v) && count($v)===2 && isset($v['label'],$v['count']) && is_string($v['label']) && is_int($v['count']) && $v['count']>=0 && $v['count']<=10;
}
function authorized32($identity,$resource,$action) {
    if (!is_array($identity) || ($identity['authenticated']??false)!==true || ($identity['active']??false)!==true) return false;
    if ($action==='admin') return ($identity['role']??null)==='admin';
    if ($action!=='read') return false;
    return isset($identity['id'],$resource['owner']) && is_int($identity['id']) && is_int($resource['owner']) && $identity['id']===$resource['owner'];
}
$reviews=[];
$good=data32('{"label":"fixture","count":2}');
$bad=!data32('{"label":"fixture","count":"2"}') && !data32('{"label":"fixture","count":2,"extra":true}') && !data32('{"label":"fixture","count":99}') && !data32('{"label":');
$reviews[]=review32('Data schema: typed positive and negative controls',$good && $bad,'Valid object accepted; wrong type, extra field, range and malformed data rejected=','Fixed JSON fixture; no application endpoint or untrusted serialized object assessed.','Use explicit validated data schemas with bounded decoding.');
$strict=(42===42) && !(42==='42') && !(false===0) && !(null==='');
$reviews[]=review32('Strict comparison: scalar type boundaries',$strict,'Same-type identity accepted and mismatched scalar types rejected=','Fixed local values; no credential comparison or authentication tested.','Validate types and use strict comparisons.');
$member=['id'=>1,'role'=>'member','authenticated'=>true,'active'=>true];
$admin=['id'=>2,'role'=>'admin','authenticated'=>true,'active'=>true];
$revoked=$member; $revoked['active']=false;
$anonymous=$admin; $anonymous['authenticated']=false;
$resource=['owner'=>1];
$owner=authorized32($member,$resource,'read') && !authorized32($admin,$resource,'read') && !authorized32($member,['owner'=>'1'],'read');
$roles=authorized32($admin,$resource,'admin') && !authorized32($member,$resource,'admin') && !authorized32($anonymous,$resource,'admin');
$revocation=!authorized32($revoked,$resource,'read') && !authorized32($member,$resource,'unknown');
$reviews[]=review32('Authorization: resource ownership and typed identity',$owner,'Owner accepted; other identity and wrong owner type denied=','Synthetic policy decisions; no real identity or remote resource assessed.','Enforce ownership and explicit typed identity checks on each protected resource.');
$reviews[]=review32('Authorization: role and authentication boundary',$roles,'Admin accepted; member and anonymous denied=','Synthetic authorization policy only; no live administrator endpoint assessed.','Apply server-side role and authentication checks to administrative actions.');
$reviews[]=review32('Session policy: revoked context and unknown action',$revocation,'Revoked context and unknown action denied=','Synthetic context state; no actual session token replay or HTTP logout tested.','Enforce revocation server-side and deny unknown actions by default.');
echo json_encode(['target'=>'local PHP CLI (operator-owned)','status'=>'completed','assessment'=>'local_runtime_diagnostic','php_runtime_evidence'=>[['endpoint'=>'local PHP CLI','sapi'=>PHP_SAPI,'evidence'=>'Fixed typed data and identity decision controls','reviews'=>$reviews]],'findings'=>[]],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR),PHP_EOL;
