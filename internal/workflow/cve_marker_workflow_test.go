package workflow

import (
  "path/filepath"
  "testing"
)

func TestInstalledCVEMarkerWorkflowsValidate(t *testing.T) {
  reg := DefaultRegistry()
  for _, name := range []string{"cve-2024-4577-php-cgi-marker.json","cve-2017-9841-phpunit-marker.json"} {
    t.Run(name,func(t *testing.T){
      path:=filepath.Join("..","..","workflows",name)
      def,err:=LoadFile(path,reg)
      if err!=nil {t.Fatal(err)}
      if def.Result.Status!="confirmed" || len(def.Steps)!=1 {t.Fatalf("invalid fixed proof definition: %+v",def)}
      bad:=def
      bad.Steps=append([]Step(nil),def.Steps...)
      bad.Steps[0].Body="<?php echo 'injected'; ?>"
      if err:=bad.Validate(reg);err==nil {t.Fatal("untrusted workflow-provided PHP body was accepted")}
      bad=def
      bad.Steps=append([]Step(nil),def.Steps...)
      bad.Steps[0].Path="./alternate.php"
      if err:=bad.Validate(reg);err==nil {t.Fatal("untrusted workflow-selected endpoint was accepted")}
    })
  }
}
