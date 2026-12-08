package main

import (
    "testing"
)

func hasCLIFlag(args []string, flag string) bool {
    for _,arg:=range args{if arg==flag{return true}}
    return false
}
func hasCLIValue(args []string, flag,value string) bool {
    for i:=0;i<len(args)-1;i++ {if args[i]==flag&&args[i+1]==value{return true}}
    return false
}

func TestGuidedEnvironmentValidation(t *testing.T) {
    for _,name:=range []string{"BAD-NAME","A;B","1BAD","lowercase"}{
        if err:=cliConfiguredEnv(name);err==nil{t.Fatalf("accepted invalid env name %q",name)}
    }
    t.Setenv("VALID_COOKIE_ENV","cookie=value")
    if err:=cliConfiguredEnv("VALID_COOKIE_ENV");err!=nil{t.Fatal(err)}
}
