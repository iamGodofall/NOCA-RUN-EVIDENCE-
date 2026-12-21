package main

import (
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestPythonFloatCanonicalizationVectors(t *testing.T) {
 cases := map[string]string{
  "1.0":"1.0", "-0.0":"-0.0", "0.0001":"0.0001", "0.00001":"1e-05",
  "1000000000000000.0":"1000000000000000.0", "1e+16":"1e+16",
  "1.2345678901234567":"1.2345678901234567", "1e-07":"1e-07",
  "1.2e+20":"1.2e+20", "1000000.0":"1000000.0",
  "1e-324":"0.0", "-1e-324":"-0.0", "1e-4000":"0.0",
  "5e-324":"5e-324", "-5e-324":"-5e-324",
 }
 for input,want := range cases {
  got,err:=canonical(json.Number(input)); if err!=nil {t.Fatalf("%s: %v",input,err)}
  if string(got)!=want {t.Errorf("%s: got %s want %s",input,got,want)}
 }
}

func TestFloatCanonicalizationRejectsOverflowAndNonFinite(t *testing.T) {
 for _, input := range []string{"1e309", "-1e309", "NaN", "Infinity", "-Infinity"} {
  if _, err := canonical(json.Number(input)); err == nil {
   t.Errorf("expected non-finite or out-of-range number rejection: %s", input)
  }
 }
}

func TestDuplicateKeysAndUnpairedSurrogatesRejected(t *testing.T) {
 for _,raw:=range []string{"{\"x\":1,\"x\":2}","\"\\ud800\"","\"\\udc00\""} {
  if _,err:=decodeStrict([]byte(raw));err==nil {t.Errorf("expected rejection: %s",raw)}
 }
 if _,err:=decodeStrict([]byte("\"\\ud83d\\ude00\""));err!=nil {t.Fatalf("valid pair rejected: %v",err)}
}
func TestPythonSignedGoldenPackageVerifies(t *testing.T) {
 result:=verify(filepath.Join("testdata","python-signed-float-package.json"),filepath.Join("testdata","python-public.pem"),"")
 if result["valid"]!=true {t.Fatalf("golden package failed: %#v",result)}
}
func TestTamperedGoldenPackageRejected(t *testing.T) {
 raw,err:=os.ReadFile(filepath.Join("testdata","python-signed-float-package.json"));if err!=nil{t.Fatal(err)}
 raw=[]byte(strings.Replace(string(raw),"cross-language-float-fixture","forged-run",1))
 p:=filepath.Join(t.TempDir(),"tampered.json");if err=os.WriteFile(p,raw,0600);err!=nil{t.Fatal(err)}
 result:=verify(p,filepath.Join("testdata","python-public.pem"),"")
 if result["valid"]!=false {t.Fatalf("tampered package valid: %#v",result)}
}

func TestExcessiveJSONNestingRejected(t *testing.T) {
 raw := []byte(strings.Repeat("[", 1002) + "0" + strings.Repeat("]", 1002))
 if _, err := decodeStrict(raw); err == nil { t.Fatal("expected nesting limit rejection") }
}

func TestPinnedFingerprintMismatchRejected(t *testing.T) {
 result := verify(filepath.Join("testdata", "python-signed-float-package.json"), filepath.Join("testdata", "python-public.pem"), strings.Repeat("0", 64))
 if result["valid"] != false { t.Fatalf("wrong fingerprint pin accepted: %#v", result) }
}

func TestUppercaseSignatureHexRejected(t *testing.T) {
 raw, err := os.ReadFile(filepath.Join("testdata", "python-signed-float-package.json")); if err != nil { t.Fatal(err) }
 sig := "5a105c21e0160c9d2f6b88cc80ea237f10a64e171ece2202113640f4f522defc8e331b99c3752c31f4356a642db230cb1ad1b973fc2853bc8026c47a1e94000d"
 raw = []byte(strings.Replace(string(raw), sig, strings.ToUpper(sig), 1))
 p := filepath.Join(t.TempDir(), "uppercase-signature.json"); if err = os.WriteFile(p, raw, 0600); err != nil { t.Fatal(err) }
 result := verify(p, filepath.Join("testdata", "python-public.pem"), "")
 if result["valid"] != false { t.Fatalf("uppercase signature accepted: %#v", result) }
}
