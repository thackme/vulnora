<?php
// CLI only. All values are fixed synthetic data; no external input or network.
if (PHP_SAPI !== 'cli' || $argc !== 1) { exit(2); }
function review($area, $ok, $evidence, $limitations, $remediation) {
    return ['area'=>$area, 'status'=>$ok?'observed':'inconclusive', 'evidence'=>$evidence, 'limitations'=>$limitations, 'remediation'=>$remediation];
}
function flag($value) { return $value ? 'true' : 'false'; }
$same = (42 === 42);
$differentType = (42 !== '42');
$looseEqual = (42 == '42');
$reviews = [];
$reviews[] = review('Loose comparison: fixed type controls', $same && $differentType && $looseEqual, 'Same-type strict equality='.flag($same).'; different-type strict rejection='.flag($differentType).'; loose equality='.flag($looseEqual), 'Synthetic integer and string values only; no credential or authorization decision tested.', 'Use explicit validation and strict comparisons for security-sensitive decisions.');
$sample = ['label'=>'fixture', 'count'=>2];
$roundtrip = unserialize(serialize($sample), ['allowed_classes'=>false, 'max_depth'=>8]);
$dataOK = ($roundtrip === $sample);
$reviews[] = review('Deserialization: fixed data roundtrip', $dataOK, 'Fixed array roundtrip='.flag($dataOK), 'Only locally generated trusted serialized data; no external input tested.', 'Prefer JSON with explicit schema validation for untrusted data.');
$object = new stdClass();
$object->label = 'fixture';
$decoded = unserialize(serialize($object), ['allowed_classes'=>false, 'max_depth'=>8]);
$blocked = is_object($decoded) && get_class($decoded) === '__PHP_Incomplete_Class';
$reviews[] = review('Deserialization: object class restriction', $blocked, 'Fixed object reconstructed only as incomplete class='.flag($blocked), 'Built-in inert object only; no application classes, magic methods, gadget chains or code execution tested. Class restriction alone is not a guarantee of safe untrusted deserialization.', 'Avoid unserialize on untrusted input; migrate to validated data formats.');
$report = ['target'=>'local PHP CLI (operator-owned)', 'status'=>'completed', 'assessment'=>'local_runtime_diagnostic', 'php_runtime_evidence'=>[['endpoint'=>'local PHP CLI','sapi'=>PHP_SAPI,'evidence'=>'Fixed synthetic PHP data policy diagnostic','reviews'=>$reviews]], 'findings'=>[]];
echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), PHP_EOL;
