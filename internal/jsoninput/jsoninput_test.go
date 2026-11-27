package jsoninput

import "testing"

func TestBOMAcceptedAndOtherPrefixesRejected(t *testing.T) {
	var obj struct {
		Count int `json:"count"`
	}
	for _, input := range [][]byte{[]byte(`{"count":3}`), append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"count":3}`)...)} {
		if err := Unmarshal(input, &obj); err != nil || obj.Count != 3 {
			t.Fatalf("failed %v", err)
		}
	}
	for _, input := range [][]byte{[]byte("garbage{}"), []byte{0xff, 0xfe, 0x7b, 0x7d}} {
		if err := Unmarshal(input, &obj); err == nil {
			t.Fatal("accepted invalid prefix")
		}
	}
}
