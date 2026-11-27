package dvwacmd

import "testing"

func TestPingBaselineOperatingSystems(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		want       bool
	}{
		{"linux", `<pre>PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.
64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.03 ms</pre>`, true},
		{"windows", "<pre>Pinging 127.0.0.1 with 32 bytes of data:\nReply from 127.0.0.1: bytes=32 time<1ms TTL=128</pre>", true},
		{"failure", `<pre>Pinging 127.0.0.1 with 32 bytes of data: Request timed out.</pre>`, false},
		{"no_pre", `Pinging 127.0.0.1 with 32 bytes of data: Reply from 127.0.0.1:`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := pingBaselineObserved(tt.body); got != tt.want {
				t.Fatalf("got %v want %v", got, tt.want)
			}
		})
	}
}
