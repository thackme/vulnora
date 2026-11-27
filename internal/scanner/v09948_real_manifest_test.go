package scanner

import (
	"path/filepath"
	"testing"
)

func TestV09948RealDeploymentManifests(t *testing.T) {
	buildPath := filepath.Join(
		"..", "..", "release",
		"v09948-r2-build-provenance-p139.json",
	)

	runtimePath := filepath.Join(
		"..", "..", "release",
		"v09948-r2-runtime-binaries-p140.json",
	)

	cases := []struct {
		container string
		runtime   string
		version   string
		binary    string
	}{
		{
			"r2cgi-cgi-1",
			"cgi",
			"8.2.36",
			"/usr/bin/php-cgi",
		},
		{
			"r2fpm-fpm-observable-1",
			"fpm",
			"8.3.37",
			"/usr/local/sbin/php-fpm",
		},
		{
			"r2fpm-fpm-restricted-1",
			"fpm",
			"8.3.37",
			"/usr/local/sbin/php-fpm",
		},
		{
			"wordpress-wordpress-1",
			"apache",
			"8.3.37",
			"/usr/lib/apache2/modules/libphp.so",
		},
	}

	hashes := make(map[string]string)

	for _, tc := range cases {
		t.Run(tc.container, func(t *testing.T) {
			identity, err := LoadDeploymentIdentity(
				buildPath, runtimePath, tc.container,
			)
			if err != nil {
				t.Fatal(err)
			}

			if identity.Runtime != tc.runtime ||
				identity.PHPVersion != tc.version ||
				identity.BinaryPath != tc.binary {
				t.Fatalf("incorrect identity: %+v", identity)
			}

			if len(identity.BinarySHA256) != 64 ||
				len(identity.ImageID) != 71 {
				t.Fatalf("invalid identity hashes: %+v", identity)
			}

			hashes[tc.container] = identity.BinarySHA256
		})
	}

	if hashes["r2fpm-fpm-observable-1"] !=
		hashes["r2fpm-fpm-restricted-1"] {
		t.Fatal("identical FPM image builds have different binary hashes")
	}
}
