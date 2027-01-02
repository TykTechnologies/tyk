package gateway

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gatewayProcessEnv marks a run of the test binary as a Gateway process: TestMain then calls Start.
const gatewayProcessEnv = "TYK_TEST_GATEWAY_PROCESS"

const processTestSecret = "process-test"

// gatewayProcess is a Gateway started the way the released binary starts: Start, a config file,
// TYK_GW_* settings, API definitions from files, and signals.
type gatewayProcess struct {
	cmd     *exec.Cmd
	url     string
	output  string
	started time.Time
	exited  chan struct{}
}

// startGatewayProcess starts a Gateway with the given number of keyless APIs, each at /api-<n>/.
// env holds settings as KEY=value.
func startGatewayProcess(t *testing.T, apis int, env ...string) *gatewayProcess {
	t.Helper()
	dir := t.TempDir()
	appPath := filepath.Join(dir, "apps")
	policyPath := filepath.Join(dir, "policies")
	for _, path := range []string{appPath, policyPath} {
		require.NoError(t, os.Mkdir(path, 0o755))
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(upstream.Close)

	writeJSON := func(path string, v any) {
		data, err := json.Marshal(v)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0o600))
	}
	for i := range apis {
		name := "api-" + strconv.Itoa(i)
		writeJSON(filepath.Join(appPath, name+".json"), map[string]any{
			"name": name, "api_id": name, "org_id": "default", "use_keyless": true, "active": true,
			"version_data": map[string]any{
				"not_versioned": true,
				"versions":      map[string]any{"Default": map[string]any{"name": "Default"}},
			},
			"proxy": map[string]any{"listen_path": "/" + name + "/", "target_url": upstream.URL, "strip_listen_path": true},
		})
	}

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port //nolint:errcheck // a TCP listener has a TCP address
	require.NoError(t, ln.Close())

	templates, err := filepath.Abs("../templates")
	require.NoError(t, err)
	confPath := filepath.Join(dir, "tyk.conf")
	writeJSON(confPath, map[string]any{
		"listen_address": "127.0.0.1", "listen_port": port, "secret": processTestSecret,
		"app_path": appPath, "template_path": templates, "allow_insecure_configs": true,
		"storage":  map[string]any{"type": "redis", "host": "localhost", "port": 6379},
		"policies": map[string]any{"policy_source": "file", "policy_path": policyPath},
	})

	p := &gatewayProcess{
		url:    "http://127.0.0.1:" + strconv.Itoa(port),
		output: filepath.Join(dir, "gateway.log"),
		exited: make(chan struct{}),
	}
	output, err := os.Create(p.output)
	require.NoError(t, err)

	p.cmd = exec.CommandContext(t.Context(), os.Args[0], "--conf", confPath)
	p.cmd.Env = append(os.Environ(), gatewayProcessEnv+"=1", "TYK_GW_LOGLEVEL=debug")
	p.cmd.Env = append(p.cmd.Env, env...)
	p.cmd.Stdout, p.cmd.Stderr = output, output
	p.started = time.Now()
	require.NoError(t, p.cmd.Start())
	go func() {
		defer close(p.exited)
		_ = p.cmd.Wait() //nolint:errcheck // the tests check the exit through exited and the output
		_ = output.Close()
	}()

	t.Cleanup(func() {
		_ = p.cmd.Process.Kill() //nolint:errcheck // already gone after a clean exit
		<-p.exited
		if t.Failed() {
			out := p.read(t)
			t.Logf("end of the Gateway's output:\n%s", out[max(0, len(out)-4000):])
		}
	})
	return p
}

func (p *gatewayProcess) read(t *testing.T) string {
	t.Helper()
	out, err := os.ReadFile(p.output)
	require.NoError(t, err)
	return string(out)
}

// get returns the status of a GET, which must be answered within two seconds.
func (p *gatewayProcess) get(t *testing.T, path string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, p.url+path, nil)
	require.NoError(t, err)
	req.Header.Set("X-Tyk-Authorization", processTestSecret)
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	require.NoError(t, err, "GET %s", path)
	require.NoError(t, resp.Body.Close())
	return resp.StatusCode
}

// awaitAPIs waits until the Gateway lists the given number of APIs and one of them answers.
// It returns how long that took from the start of the process.
func (p *gatewayProcess) awaitAPIs(t *testing.T, apis int) time.Duration {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	loaded := func() int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, p.url+"/tyk/apis", nil)
		require.NoError(t, err)
		req.Header.Set("X-Tyk-Authorization", processTestSecret)
		resp, err := client.Do(req)
		if err != nil {
			return -1
		}
		defer resp.Body.Close()
		var list []json.RawMessage
		if json.NewDecoder(resp.Body).Decode(&list) != nil {
			return -1
		}
		return len(list)
	}

	last := -1
	require.Eventually(t, func() bool {
		last = loaded()
		return last == apis
	}, 60*time.Second, 100*time.Millisecond, "the Gateway lists %d APIs, want %d", last, apis)
	took := time.Since(p.started)

	assert.Equal(t, http.StatusOK, p.get(t, "/hello"))
	assert.Equal(t, http.StatusOK, p.get(t, fmt.Sprintf("/api-%d/", apis-1)))
	return took
}

// requestUntil sends requests, each of which must be answered with 200, until done reports true.
func (p *gatewayProcess) requestUntil(t *testing.T, limit time.Duration, what string, done func() bool) {
	t.Helper()
	start := time.Now()
	requests := 0
	for ; !done(); requests++ {
		require.Less(t, time.Since(start), limit, "after %d requests: %s", requests, what)
		require.Equal(t, http.StatusOK, p.get(t, "/api-0/"))
	}
	t.Logf("%d requests in %s, all answered with 200", requests, time.Since(start).Round(time.Millisecond))
}

func (p *gatewayProcess) logged(t *testing.T, text string) func() bool {
	return func() bool { return strings.Contains(p.read(t), text) }
}

// terminate sends SIGTERM and fails when the process is still running after limit.
func (p *gatewayProcess) terminate(t *testing.T, limit time.Duration) {
	t.Helper()
	require.NoError(t, p.cmd.Process.Signal(syscall.SIGTERM))
	select {
	case <-p.exited:
	case <-time.After(limit):
		t.Fatalf("the Gateway was still running %s after SIGTERM", limit)
	}
}

func tcpSyslogEnv(addr string) []string {
	return []string{"TYK_GW_USESYSLOG=true", "TYK_GW_SYSLOGTRANSPORT=tcp", "TYK_GW_SYSLOGNETWORKADDR=" + addr}
}

// relisten starts a receiver on an address that was in use a moment ago.
func relisten(t *testing.T, addr string) *logReceiver {
	t.Helper()
	var receiver *logReceiver
	require.Eventually(t, func() bool {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
		if err != nil {
			return false
		}
		require.NoError(t, ln.Close())
		receiver = listenLogReceiver(t, addr, everyConnection)
		return true
	}, 10*time.Second, 50*time.Millisecond, "the address %s stayed in use", addr)
	return receiver
}

const processTestAPIs = 175

// A receiver that accepts the connection and never reads must cost log lines only: the APIs load,
// requests are answered, the loss is reported, and the Gateway still stops when told to.
func Test_GW_process_stalledLogReceiver(t *testing.T) {
	outputs := map[string]func(addr string) []string{
		"syslog": tcpSyslogEnv,
		"logstash": func(addr string) []string {
			return []string{"TYK_GW_USELOGSTASH=true", "TYK_GW_LOGSTASHTRANSPORT=tcp", "TYK_GW_LOGSTASHNETWORKADDR=" + addr}
		},
	}

	for name, env := range outputs {
		t.Run(name, func(t *testing.T) {
			receiver := listenLogReceiver(t, "127.0.0.1:0", noConnection)
			p := startGatewayProcess(t, processTestAPIs, env(receiver.Addr().String())...)

			p.awaitAPIs(t, processTestAPIs)

			warning := "dropped log lines: the " + name + " receiver is not keeping up"
			p.requestUntil(t, 2*time.Minute, "no warning about dropped log lines", p.logged(t, warning))

			// the flush at shutdown has a limit of 5 seconds
			p.terminate(t, 15*time.Second)
			assert.Contains(t, p.read(t), "queued log lines for "+name+" were not delivered before shutdown")
		})
	}
}

// The receiver reads while the APIs load and stalls later, under traffic.
func Test_GW_process_logReceiverStallsUnderTraffic(t *testing.T) {
	receiver := listenLogReceiver(t, "127.0.0.1:0", everyConnection)
	p := startGatewayProcess(t, processTestAPIs, tcpSyslogEnv(receiver.Addr().String())...)
	p.awaitAPIs(t, processTestAPIs)
	receiver.await(t, "API Loaded")

	receiver.stalled.Store(true)

	p.requestUntil(t, 2*time.Minute, "no warning about dropped log lines", p.logged(t, "dropped log lines"))
}

// A healthy receiver gets the lines of the API load and of the shutdown, and gets lines again after
// it was restarted on the same address.
func Test_GW_process_healthyLogReceiver(t *testing.T) {
	receiver := listenLogReceiver(t, "127.0.0.1:0", everyConnection)
	addr := receiver.Addr().String()
	p := startGatewayProcess(t, processTestAPIs, tcpSyslogEnv(addr)...)
	p.awaitAPIs(t, processTestAPIs)

	line := receiver.await(t, "API Loaded")
	assert.Regexp(t, `^<[67]>\S+ \S+ \S+\[\d+\]: `, line, "not a whole syslog line")

	receiver.release()
	assert.Equal(t, http.StatusOK, p.get(t, "/api-0/"))
	receiver = relisten(t, addr)
	p.requestUntil(t, 2*time.Minute, "no line reached the restarted receiver", func() bool { return len(receiver.lines) > 0 })

	p.terminate(t, 15*time.Second)
	receiver.await(t, "Terminating.")
}

// A receiver that is down when the Gateway starts is reported, holds nothing up, and gets lines
// once it is up.
func Test_GW_process_logReceiverStartsLater(t *testing.T) {
	addr := closedTCPAddr(t)
	p := startGatewayProcess(t, processTestAPIs, tcpSyslogEnv(addr)...)
	p.awaitAPIs(t, processTestAPIs)

	out := p.read(t)
	assert.Contains(t, out, "Error making connection for syslog")
	// reports come at most once per interval of 10 seconds
	assert.LessOrEqual(t, strings.Count(out, "Error making connection for syslog"), 3)

	receiver := relisten(t, addr)
	p.requestUntil(t, 2*time.Minute, "no line reached the receiver that started later", func() bool { return len(receiver.lines) > 0 })
}

// A receiver that never answers the connection attempt does not delay the API load, and a Gateway
// with syslog off does not connect at all.
func Test_GW_process_logReceiverNeverAnswers(t *testing.T) {
	idle := listenLogReceiver(t, "127.0.0.1:0", noConnection)
	off := startGatewayProcess(t, 181, "TYK_GW_USESYSLOG=false", "TYK_GW_SYSLOGTRANSPORT=tcp",
		"TYK_GW_SYSLOGNETWORKADDR="+idle.Addr().String())
	baseline := off.awaitAPIs(t, 181)
	assert.Zero(t, idle.connections(), "a Gateway with syslog off connected to the receiver")
	off.terminate(t, 15*time.Second)

	// a reserved address: the attempt gets no answer, or fails at once on a machine without a route
	p := startGatewayProcess(t, 181, tcpSyslogEnv("192.0.2.1:514")...)
	assert.Less(t, p.awaitAPIs(t, 181), baseline+3*time.Second)
}

func Test_GW_process_udpLogReceivers(t *testing.T) {
	t.Run("syslog to a receiver that does not read", func(t *testing.T) {
		receiver := listenUDP(t)
		p := startGatewayProcess(t, processTestAPIs, "TYK_GW_USESYSLOG=true", "TYK_GW_SYSLOGTRANSPORT=udp",
			"TYK_GW_SYSLOGNETWORKADDR="+receiver.LocalAddr().String())
		p.awaitAPIs(t, processTestAPIs)
		for range 500 {
			require.Equal(t, http.StatusOK, p.get(t, "/api-0/"))
		}

		// the receiver's buffer is full by now; once it reads, datagrams still arrive
		require.NoError(t, receiver.SetReadDeadline(time.Now().Add(10*time.Second)))
		awaitPacket(t, receiver, func(packet []byte) bool { return strings.HasPrefix(string(packet), "<") })
	})

	t.Run("logstash", func(t *testing.T) {
		receiver := listenUDP(t)
		require.NoError(t, receiver.SetReadDeadline(time.Now().Add(60*time.Second)))
		p := startGatewayProcess(t, processTestAPIs, "TYK_GW_USELOGSTASH=true", "TYK_GW_LOGSTASHTRANSPORT=udp",
			"TYK_GW_LOGSTASHNETWORKADDR="+receiver.LocalAddr().String())
		p.awaitAPIs(t, processTestAPIs)

		awaitPacket(t, receiver, func(packet []byte) bool {
			var line map[string]any
			return json.Unmarshal(packet, &line) == nil && line["type"] == appName && line["message"] != nil
		})
	})
}

// With the real time limits a stalled connection is left after 30 seconds. The next one gets whole
// lines and the number of lines that were dropped.
func Test_GW_process_stalledLogReceiverIsReplaced(t *testing.T) {
	if ok, _ := strconv.ParseBool(os.Getenv("TEST_LOG_RECEIVER_SLOW")); !ok { //nolint:errcheck // unset means off
		t.Skip("takes about a minute; enable with TEST_LOG_RECEIVER_SLOW=1")
	}

	receiver := listenLogReceiver(t, "127.0.0.1:0", func(n int) bool { return n > 1 })
	p := startGatewayProcess(t, processTestAPIs, tcpSyslogEnv(receiver.Addr().String())...)
	p.awaitAPIs(t, processTestAPIs)

	p.requestUntil(t, 3*time.Minute, "the stalled connection was not replaced", func() bool { return receiver.connections() > 1 })

	line := receiver.await(t, "lines for syslog were not sent since the last report")
	assert.Regexp(t, `^<4>.*dropped log lines: [1-9]\d* lines for syslog`, line)
	assert.Regexp(t, `^<\d>\S+ \S+ \S+\[\d+\]: `, <-receiver.lines, "the new connection got a cut line")
}
