package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/cloudflare-go"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
)

func pod(phase corev1.PodPhase, ready corev1.ConditionStatus) corev1.Pod {
	return corev1.Pod{Status: corev1.PodStatus{Phase: phase, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}}}
}

func TestPodReady(t *testing.T) {
	// worker64, 2026-12-02: node unreachable, pod stays Running with Ready=False.
	if podReady(pod(corev1.PodRunning, corev1.ConditionFalse)) {
		t.Fatal("pod on a dead node counted as ready")
	}
	if !podReady(pod(corev1.PodRunning, corev1.ConditionTrue)) {
		t.Fatal("healthy pod not counted")
	}
}

func TestSyncChangedRetriesOnlyFailedDomain(t *testing.T) {
	want := map[string]record{
		"a.webtor.io": {IPs: []string{"1.1.1.1"}},
		"b.webtor.io": {IPs: []string{"2.2.2.2"}},
	}
	synced, failed := map[string]record{}, map[string]failure{}
	now := time.Unix(0, 0)
	calls := map[string]int{}
	var mu sync.Mutex
	fail := true
	syncFn := func(name string, _ record) error {
		mu.Lock()
		defer mu.Unlock()
		calls[name]++
		if name == "a.webtor.io" && fail {
			return errors.New("cloudflare 500")
		}
		return nil
	}
	if err := syncChanged(want, synced, failed, now, syncFn); err == nil {
		t.Fatal("failed sync not reported")
	}
	if _, ok := synced["a.webtor.io"]; ok {
		t.Fatal("failed domain cached: its retry would wait for the full check")
	}
	fail = false
	if err := syncChanged(want, synced, failed, now.Add(10*time.Second), syncFn); err != nil {
		t.Fatal(err)
	}
	if calls["a.webtor.io"] != 2 || calls["b.webtor.io"] != 1 {
		t.Fatalf("want a retried at the next check and b synced once, got %v", calls)
	}
	if err := syncChanged(want, synced, failed, now.Add(20*time.Second), syncFn); err != nil || calls["a.webtor.io"] != 2 || calls["b.webtor.io"] != 1 {
		t.Fatalf("unchanged domains synced again: %v", calls)
	}
	if len(failed) != 0 {
		t.Fatalf("success left a backoff behind: %v", failed)
	}
}

func TestSyncChangedBacksOffRepeatedFailure(t *testing.T) {
	checkInterval, fullCheckInterval = 10, 600
	want := map[string]record{"a.webtor.io": {IPs: []string{"1.1.1.1"}}}
	synced, failed := map[string]record{}, map[string]failure{}
	start := time.Unix(0, 0)
	var at []int
	syncFn := func(string, record) error { return errors.New("cloudflare refuses") }
	for s := 0; s <= 700; s += 10 {
		now := start.Add(time.Duration(s) * time.Second)
		before := failed["a.webtor.io"].count
		_ = syncChanged(want, synced, failed, now, syncFn)
		if failed["a.webtor.io"].count != before {
			at = append(at, s)
		}
	}
	// Retries at the next check, then after 10, 20, 40 ... s, capped at the full check interval.
	if !reflect.DeepEqual(at, []int{0, 10, 20, 40, 80, 160, 320, 640}) {
		t.Fatalf("tries at %v", at)
	}
	// New records for the domain (a node died) are tried at once despite the backoff.
	want["a.webtor.io"] = record{IPs: []string{"2.2.2.2"}}
	n := failed["a.webtor.io"].count
	_ = syncChanged(want, synced, failed, start.Add(650*time.Second), syncFn)
	if f := failed["a.webtor.io"]; f.count != 1 {
		t.Fatalf("changed records waited for the backoff (%d failures before): %+v", n, f)
	}
}

// fakeCloudflare serves one zone with the given A records and logs every call
// that changes them. Adding refuseIP fails with a 400.
func fakeCloudflare(t *testing.T, recs []cloudflare.DNSRecord, refuseIP string) (*cloudflare.API, *[]string) {
	t.Helper()
	var log []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := `"result_info":{"page":1,"per_page":100,"total_pages":1,"count":1,"total_count":1}`
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			fmt.Fprintf(w, `{"success":true,"result":[{"id":"z1","name":"webtor.io"}],%s}`, info)
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/dns_records":
			b, _ := json.Marshal(recs)
			fmt.Fprintf(w, `{"success":true,"result":%s,%s}`, b, info)
		default:
			var rr cloudflare.DNSRecord
			_ = json.NewDecoder(r.Body).Decode(&rr)
			call := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/zones/z1/dns_records")
			if rr.Content != "" {
				call += fmt.Sprintf(" %s proxied=%v ttl=%d", rr.Content, *rr.Proxied, rr.TTL)
			}
			log = append(log, call)
			if r.Method == http.MethodPost && rr.Content == refuseIP {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"success":false,"errors":[{"code":81045,"message":"Record quota exceeded."}]}`)
				return
			}
			fmt.Fprint(w, `{"success":true,"result":{}}`)
		}
	}))
	t.Cleanup(srv.Close)
	api, err := cloudflare.New("key", "me@example.com", cloudflare.BaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	return api, &log
}

func a(id, ip string, proxied bool, ttl int) cloudflare.DNSRecord {
	return cloudflare.DNSRecord{ID: id, Type: "A", Name: "webhook.webtor.io", Content: ip, Proxied: &proxied, TTL: ttl}
}

func TestSyncDNS(t *testing.T) {
	for _, tc := range []struct {
		name     string
		recs     []cloudflare.DNSRecord
		want     record
		refuseIP string
		log      []string
	}{
		{
			// webhook.webtor.io on 2026-12-02: Auto TTL kept a dead node in resolvers for 300 s.
			name: "dns-only record on auto ttl is lowered in place",
			recs: []cloudflare.DNSRecord{a("r1", "1.1.1.1", false, 1)},
			want: record{IPs: []string{"1.1.1.1"}},
			log:  []string{"PATCH /r1 1.1.1.1 proxied=false ttl=60"},
		},
		{
			name: "proxied record keeps auto ttl",
			recs: []cloudflare.DNSRecord{a("r1", "1.1.1.1", true, 1)},
			want: record{IPs: []string{"1.1.1.1"}, Proxied: true},
		},
		{
			name: "proxy flag flips in place",
			recs: []cloudflare.DNSRecord{a("r1", "1.1.1.1", false, 60)},
			want: record{IPs: []string{"1.1.1.1"}, Proxied: true},
			log:  []string{"PATCH /r1 1.1.1.1 proxied=true ttl=1"},
		},
		{
			// A selector change replaces every IP: the name must never be left without records.
			name: "new records are created before stale ones are dropped",
			recs: []cloudflare.DNSRecord{a("r1", "1.1.1.1", false, 60), a("r2", "2.2.2.2", false, 60)},
			want: record{IPs: []string{"3.3.3.3", "4.4.4.4"}},
			log: []string{
				"POST  3.3.3.3 proxied=false ttl=60",
				"POST  4.4.4.4 proxied=false ttl=60",
				"DELETE /r1",
				"DELETE /r2",
			},
		},
		{
			// A refused new node must not keep a dead node's IP in DNS (webhook, 2026-12-02).
			name:     "a failed add still drops the dead node while a wanted record stays",
			recs:     []cloudflare.DNSRecord{a("r1", "1.1.1.1", false, 60), a("r2", "2.2.2.2", false, 60)},
			want:     record{IPs: []string{"1.1.1.1", "3.3.3.3"}},
			refuseIP: "3.3.3.3",
			log:      []string{"POST  3.3.3.3 proxied=false ttl=60", "DELETE /r2"},
		},
		{
			name:     "nothing is dropped when no wanted record exists",
			recs:     []cloudflare.DNSRecord{a("r2", "2.2.2.2", false, 60)},
			want:     record{IPs: []string{"3.3.3.3"}},
			refuseIP: "3.3.3.3",
			log:      []string{"POST  3.3.3.3 proxied=false ttl=60"},
		},
		{
			name: "records of other names are left alone",
			recs: []cloudflare.DNSRecord{{ID: "r9", Type: "A", Name: "webtor.io", Content: "9.9.9.9", Proxied: new(bool), TTL: 1}},
			want: record{IPs: []string{"1.1.1.1"}},
			log:  []string{"POST  1.1.1.1 proxied=false ttl=60"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, log := fakeCloudflare(t, tc.recs, tc.refuseIP)
			err := syncDNS(context.Background(), api, "webhook.webtor.io", tc.want)
			if (err != nil) != (tc.refuseIP != "") {
				t.Fatalf("err=%v", err)
			}
			if !reflect.DeepEqual(*log, tc.log) && !(len(*log) == 0 && len(tc.log) == 0) {
				t.Fatalf("calls:\n%q\nwant:\n%q", *log, tc.log)
			}
		})
	}
}

func TestWantedRecords(t *testing.T) {
	// Moving from ingress-nginx (release nginx-ingress) to NGINX Ingress
	// Controller (release nginx-ingress-nic): pods of both releases count, a
	// shadow release of the new one (nginx-ingress-nic-shadow, in its own
	// namespace) never does, and a drain label takes a node out of DNS.
	pn, ps, ns, nat := podNamespace, podSelector, nodeSelector, nodeAddressType
	t.Cleanup(func() { podNamespace, podSelector, nodeSelector, nodeAddressType = pn, ps, ns, nat })
	podNamespace = "nginx-ingress"
	podSelector = "app.kubernetes.io/instance in (nginx-ingress,nginx-ingress-nic)"
	nodeSelector = "example.com/dnslb-drain!=true"
	nodeAddressType = "InternalIP"

	nodes := map[string]struct{ role, ip string }{
		"edge-1":   {"example.com/edge", "192.0.2.1"},
		"edge-2":   {"example.com/edge", "192.0.2.2"},
		"worker-1": {"example.com/worker", "192.0.2.11"},
		"worker-2": {"example.com/worker", "192.0.2.12"},
	}
	// Labels the two charts put on their pods: ingress-nginx and nginx-ingress.
	controllers := map[string]struct{ ns, name, instance string }{
		"old":    {"nginx-ingress", "ingress-nginx", "nginx-ingress"},
		"nic":    {"nginx-ingress", "nginx-ingress", "nginx-ingress-nic"},
		"shadow": {"nginx-ingress-shadow", "nginx-ingress", "nginx-ingress-nic-shadow"},
		// Each lock alone: the shadow in the main namespace, and the main release name in another namespace.
		"shadow-same-ns": {"nginx-ingress", "nginx-ingress", "nginx-ingress-nic-shadow"},
		"nic-other-ns":   {"nginx-ingress-shadow", "nginx-ingress", "nginx-ingress-nic"},
	}
	everyOld := []string{"old/edge-1", "old/edge-2", "old/worker-1", "old/worker-2"}
	edges := []string{"192.0.2.1", "192.0.2.2"}
	workers := []string{"192.0.2.11", "192.0.2.12"}

	for _, tc := range []struct {
		name    string
		ready   []string // controller/node of every Ready ingress pod
		drained []string
		web     []string // nil: no record wanted, the existing ones stay
		api     []string
	}{
		{
			name:  "a twin Ingress does not rewrite the original's records",
			ready: everyOld,
			web:   edges,
			api:   workers,
		},
		{
			// The shadow shares the new chart's name label: counted, it would keep
			// a node in DNS whose :443 nobody serves.
			name:  "a shadow pod does not keep a node whose controller is gone",
			ready: []string{"shadow/edge-1", "old/edge-2", "shadow/worker-1", "old/worker-2"},
			web:   []string{"192.0.2.2"},
			api:   []string{"192.0.2.12"},
		},
		{
			name:  "the instance selector alone keeps the shadow out",
			ready: []string{"shadow-same-ns/edge-1", "old/edge-2", "shadow-same-ns/worker-1", "old/worker-2"},
			web:   []string{"192.0.2.2"},
			api:   []string{"192.0.2.12"},
		},
		{
			name:  "the pod namespace alone keeps another namespace out",
			ready: []string{"nic-other-ns/edge-1", "old/edge-2", "nic-other-ns/worker-1", "old/worker-2"},
			web:   []string{"192.0.2.2"},
			api:   []string{"192.0.2.12"},
		},
		{
			name:  "a pod of the new release counts",
			ready: []string{"nic/edge-1", "old/edge-2", "nic/worker-1", "old/worker-2"},
			web:   edges,
			api:   workers,
		},
		{
			name:    "a drained node leaves every record",
			ready:   everyOld,
			drained: []string{"edge-1", "worker-1"},
			web:     []string{"192.0.2.2"},
			api:     []string{"192.0.2.12"},
		},
		{
			name:    "a domain with every node drained keeps its records",
			ready:   everyOld,
			drained: []string{"edge-1", "edge-2"},
			api:     workers,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := []runtime.Object{
				&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "web"}}},
				&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "api"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "api"}}},
				ingress("web", map[string]string{
					"dnslb/node-selector":      "[web.example.com]example.com/edge=true",
					"dnslb/skip-service-check": "web.example.com",
				}, "web.example.com"),
				// Listed after the original, as the apiserver sorts by name; worst case, no dnslb annotations of its own.
				ingress("web-nic", map[string]string{"dnslb/ignore": "true"}, "web.example.com"),
				ingress("api", map[string]string{
					"dnslb/node-selector": "[api.example.com,*.api.example.com]example.com/worker=true",
				}, "api.example.com", "*.api.example.com"),
			}
			for name, n := range nodes {
				l := map[string]string{n.role: "true"}
				for _, d := range tc.drained {
					if d == name {
						l["example.com/dnslb-drain"] = "true"
					}
				}
				objs = append(objs, &corev1.Node{
					ObjectMeta: metav1.ObjectMeta{Name: name, Labels: l},
					Status: corev1.NodeStatus{
						Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: n.ip}},
						Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
					},
				})
			}
			for _, w := range []string{"worker-1", "worker-2"} {
				objs = append(objs, readyPod("default", "api-"+w, w, map[string]string{"app": "api"}))
			}
			for _, r := range tc.ready {
				c, node, _ := strings.Cut(r, "/")
				ctl := controllers[c]
				objs = append(objs, readyPod(ctl.ns, r, node, map[string]string{
					"app.kubernetes.io/name":     ctl.name,
					"app.kubernetes.io/instance": ctl.instance,
				}))
			}
			cl := fake.NewSimpleClientset(objs...)
			domains, err := getDomains(context.Background(), cl)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]record{"api.example.com": {IPs: tc.api}, "*.api.example.com": {IPs: tc.api}}
			if tc.web != nil {
				want["web.example.com"] = record{IPs: tc.web}
			}
			if got := wantedRecords(context.Background(), cl, domains); !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v\nwant %v", got, want)
			}
		})
	}
}

func ingress(name string, annotations map[string]string, hosts ...string) *networkingv1.Ingress {
	i := &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name, Annotations: annotations}}
	backend := strings.TrimSuffix(name, "-nic")
	for _, h := range hosts {
		i.Spec.Rules = append(i.Spec.Rules, networkingv1.IngressRule{Host: h, IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{
			Paths: []networkingv1.HTTPIngressPath{{Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: backend}}}},
		}}})
	}
	return i
}

func readyPod(ns, name, node string, labels map[string]string) *corev1.Pod {
	p := pod(corev1.PodRunning, corev1.ConditionTrue)
	p.ObjectMeta = metav1.ObjectMeta{Namespace: ns, Name: strings.ReplaceAll(name, "/", "-"), Labels: labels}
	p.Spec.NodeName = node
	return &p
}
