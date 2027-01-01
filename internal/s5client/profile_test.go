package s5client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const generatedProfile = "# init-env.sh\nSERVER_ADDR='192.0.2.1:28479'\nPROXY_USER=s5user\n" +
	"PROXY_PASS='private-example'\nOBFS_PSK='0123456789abcdef0123456789abcdef'\n" +
	"OBFS_FORMAT=v1\nCLIENT_LISTEN_ADDR=127.0.0.1:1080\n"

func testProfile(t *testing.T, data string) (clientParams, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env.client")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var cfg clientParams
	if err := readClientProfile(path, &cfg); err != nil {
		return cfg, err
	}
	err := prepareConfig(&cfg)
	return cfg, err
}

func TestGeneratedProfile(t *testing.T) {
	t.Setenv("PROXY_PASS", "stale")
	t.Setenv("WS_CA_FILE", "absent")
	t.Setenv("UDP_NATIVE", "true")
	cfg, err := testProfile(t, "\ufeff"+strings.ReplaceAll(generatedProfile, "\n", "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProxyPass != "private-example" || cfg.UDPNative || cfg.IngressRotation || os.Getenv("PROXY_PASS") != "stale" {
		t.Fatal("profile mixed with environment")
	}
	cfg, err = testProfile(t, generatedProfile+"INGRESS_IPS=192.0.2.1,192.0.2.2\n")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.IngressRotation || len(cfg.ingressEndpoints) != 2 || cfg.ingressEndpoints[1].serverAddr != "192.0.2.2:28479" {
		t.Fatal("expected both addresses on the generated server port")
	}
}

func TestRejectUnsafeOrIncompleteProfiles(t *testing.T) {
	for name, data := range map[string]string{
		"server":  generatedProfile + "PROXY_PASSWORD=private-example\n",
		"file":    generatedProfile + "LOG_FILE=/tmp/ignored\n",
		"local":   generatedProfile + "CLIENT_AUTH_PASS=private-example\n",
		"bind":    strings.ReplaceAll(generatedProfile, "127.0.0.1", "0.0.0.0"),
		"port":    strings.ReplaceAll(generatedProfile, "28479", "65536"),
		"secret":  strings.ReplaceAll(generatedProfile, "private-example", ""),
		"syntax":  generatedProfile + "OBFS_PSK='private-example",
		"size":    generatedProfile + "#" + strings.Repeat("x", 32<<10),
		"repeat":  generatedProfile + "INGRESS_IPS=192.0.2.1,192.0.2.1\n",
		"invalid": generatedProfile + "UDP_NATIVE=private-example\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := testProfile(t, data)
			if err == nil || strings.Contains(err.Error(), "private-example") {
				t.Fatal("profile accepted or secret included in diagnostic")
			}
		})
	}
}
