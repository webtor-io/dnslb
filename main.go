package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cloudflare/cloudflare-go"
	"github.com/pkg/errors"

	"github.com/namsral/flag"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	log "github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	labels "k8s.io/apimachinery/pkg/labels"
)

const (
	annotationPrefix string = "dnslb/"
)

type Service struct {
	Name      string
	Namespace string
	IPs       []string
}

type Domain struct {
	Name         string
	Flags        map[string]bool
	NodeSelector string
	Service      *Service
}

var (
	podSelector       string
	podNamespace      string
	concurrency       int
	ingressNamespace  string
	nodeSelector      string
	nodeAddressType   string
	dryRun            bool
	jsonLog           bool
	cfAPIKey          string
	cfAPIEmail        string
	kubeconfig        string
	checkInterval     int
	fullCheckInterval int
	daemon            bool
	verbose           bool
)

func main() {
	flag.Parse()
	if err := validate(); err != nil {
		fmt.Printf("bad args: %v", err)
	}
	if verbose {
		log.SetLevel(log.DebugLevel)
	}
	if jsonLog {
		log.SetFormatter(&log.JSONFormatter{})
	} else {
		log.SetFormatter(&log.TextFormatter{
			DisableColors: true,
			FullTimestamp: true,
		})
	}
	synced := map[string]record{}
	failed := map[string]failure{}
	if daemon {
		checkTicker := time.NewTicker(time.Duration(checkInterval) * time.Second)
		fullCheckTicker := time.NewTicker(time.Duration(fullCheckInterval) * time.Second)
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
		fullCheck := false
		for {
			select {
			case sig := <-sigs:
				fmt.Printf("exit %v", sig)
				return
			case <-fullCheckTicker.C:
				fullCheck = true
			case <-checkTicker.C:
				log.Debug("Start checking")
				if fullCheck {
					log.Debug("Clearing synced records cache for full check")
					synced = map[string]record{}
					fullCheck = false
				}
				if err := run(synced, failed); err != nil {
					log.WithError(err).Warn("got error")
				}
			}
		}
	} else {
		if err := run(synced, failed); err != nil {
			log.WithError(err).Warn("got error")
		}
	}
}
func validate() error {
	if cfAPIKey == "" || cfAPIEmail == "" {
		return errors.Errorf("Cloudflare ApiKey and Email MUST be defined")
	}
	if podSelector == "" {
		return errors.Errorf("pod selector MUST be defined")
	}
	if nodeAddressType != "ExternalIP" && nodeAddressType != "InternalIP" {
		return errors.Errorf("Node address type MUST be InternalIP or ExternalIP")
	}
	return nil
}

// record is the set of A records a domain should have.
type record struct {
	IPs     []string
	Proxied bool
}

// dnsOnlyTTL is the lowest TTL Cloudflare allows below Enterprise. Resolvers
// keep a dropped node's IP for this long (Auto is 300 s). Proxied records stay
// on Auto: clients only ever see Cloudflare's own addresses.
const dnsOnlyTTL = 60

// failure counts a domain's failed syncs in a row of the same records.
type failure struct {
	want  record
	count int
	next  time.Time
}

// retryDelay: the first retry comes at the next check, then the wait doubles
// up to the full check interval, so a domain Cloudflare keeps refusing does
// not eat the API rate limit (1200 requests per 5 min, shared with
// cert-manager and node-dns-syncer).
func retryDelay(count int) time.Duration {
	if count < 2 {
		return 0
	}
	limit := time.Duration(fullCheckInterval) * time.Second
	d := time.Duration(checkInterval) * time.Second
	for i := 2; i < count && d < limit; i++ {
		d *= 2
	}
	if d > limit {
		d = limit
	}
	return d
}

func run(synced map[string]record, failed map[string]failure) error {
	ctx := context.Background()

	cl, err := getClient()
	if err != nil {
		return errors.Wrap(err, "failed to initialize Kubernetes client")
	}

	// A hung request would stall every later check, failover included.
	api, err := cloudflare.New(cfAPIKey, cfAPIEmail, cloudflare.HTTPClient(&http.Client{Timeout: 30 * time.Second}))
	if err != nil {
		return errors.Wrap(err, "failed to initialize Cloudflare API")
	}

	domains, err := getDomains(ctx, cl)
	if err != nil {
		return errors.Wrap(err, "failed to get domains")
	}
	log.Debugf("%+v", domains)
	if len(domains) == 0 {
		return errors.New("no domains found")
	}

	return syncChanged(wantedRecords(ctx, cl, domains), synced, failed, time.Now(), func(name string, r record) error {
		return syncDNS(ctx, api, name, r)
	})
}

// wantedRecords leaves out a domain with no ready node, so its existing
// records are kept.
func wantedRecords(ctx context.Context, cl kubernetes.Interface, domains map[string]Domain) map[string]record {
	bySelector := map[string][]string{}
	want := map[string]record{}
	for name, d := range domains {
		nodesIPs, ok := bySelector[d.NodeSelector]
		if !ok {
			var err error
			nodesIPs, err = getNodesIPs(ctx, cl, d.NodeSelector)
			if err != nil {
				log.WithError(err).Warnf("failed to get ips with selector=%v", d.NodeSelector)
			}
			bySelector[d.NodeSelector] = nodesIPs
		}
		ips := []string{}
		if d.Flags["skip-service-check"] {
			ips = append(ips, nodesIPs...)
		} else {
			for _, a := range nodesIPs {
				for _, b := range d.Service.IPs {
					if a == b {
						ips = append(ips, a)
					}
				}
			}
		}
		if len(ips) == 0 {
			log.Warnf("no ready nodes for domain=\"%s\", keeping existing records", name)
			continue
		}
		sort.Strings(ips)
		want[name] = record{IPs: ips, Proxied: d.Flags["cloudflare-proxied"]}
	}
	return want
}

// syncChanged syncs only the domains whose wanted records differ from the last
// successful sync. A domain is remembered only once its sync succeeds: a failed
// one is retried at the next check, not at the next full check, and a failure
// does not stop the other domains. Repeated failures of the same records back
// off; new records for the domain are tried at once.
func syncChanged(want map[string]record, synced map[string]record, failed map[string]failure, now time.Time, syncFn func(string, record) error) error {
	changed := make(chan string, len(want))
	for name, r := range want {
		if reflect.DeepEqual(synced[name], r) {
			continue
		}
		if f, ok := failed[name]; ok && now.Before(f.next) && reflect.DeepEqual(f.want, r) {
			log.Debugf("domain=%v failed %d times, next retry at %v", name, f.count, f.next)
			continue
		}
		changed <- name
	}
	close(changed)
	if len(changed) == 0 {
		log.Debug("Nothing changed")
		return nil
	}
	var mu sync.Mutex
	var firstErr error
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range changed {
				err := syncFn(name, want[name])
				mu.Lock()
				if err != nil {
					log.WithError(err).Errorf("failed to sync domain=%v", name)
					delete(synced, name)
					f := failure{want: want[name], count: 1}
					if p, ok := failed[name]; ok && reflect.DeepEqual(p.want, want[name]) {
						f.count = p.count + 1
					}
					f.next = now.Add(retryDelay(f.count))
					failed[name] = f
					if firstErr == nil {
						firstErr = err
					}
				} else {
					synced[name] = want[name]
					delete(failed, name)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func syncDNS(ctx context.Context, api *cloudflare.API, domain string, want record) error {
	parts := strings.Split(domain, ".")
	zone := strings.Join(parts[len(parts)-2:], ".")
	ttl := 1 // Auto, the only TTL of a proxied record
	if !want.Proxied {
		ttl = dnsOnlyTTL
	}
	log.Debugf("processing domain=\"%s\" proxied=%v", domain, want.Proxied)
	id, err := api.ZoneIDByName(zone)
	if err != nil {
		return errors.Wrapf(err, "failed to get zone=%v", zone)
	}
	recs, err := api.DNSRecords(ctx, id, cloudflare.DNSRecord{})
	if err != nil {
		return errors.Wrapf(err, "failed to get DNS records for domain=%v", domain)
	}
	wanted := map[string]bool{}
	for _, ip := range want.IPs {
		wanted[ip] = true
	}
	present := map[string]bool{}
	stale := []cloudflare.DNSRecord{}
	// Every step goes on after a failed call: adding a new node must not keep
	// a dead node's IP in DNS.
	var firstErr error
	fail := func(err error) {
		log.WithError(err).Warnf("domain=%v", domain)
		if firstErr == nil {
			firstErr = err
		}
	}
	for _, r := range recs {
		if r.Name != domain || r.Type != "A" {
			continue
		}
		if !wanted[r.Content] || present[r.Content] {
			stale = append(stale, r)
			continue
		}
		present[r.Content] = true
		proxied := r.Proxied != nil && *r.Proxied
		if proxied == want.Proxied && (want.Proxied || r.TTL == ttl) {
			log.Debugf("record name=\"%s\" ip=%s proxied=%v already exists", domain, r.Content, proxied)
			continue
		}
		// In place: Cloudflare refuses a second record with the same IP, and a
		// delete first would leave the IP out of DNS for a moment.
		log.Debugf("update record name=\"%s\" ip=%s proxied=%v ttl=%d", domain, r.Content, want.Proxied, ttl)
		if !dryRun {
			if err := api.UpdateDNSRecord(ctx, id, r.ID, cloudflare.DNSRecord{
				Type:    "A",
				Name:    domain,
				Content: r.Content,
				Proxied: &want.Proxied,
				TTL:     ttl,
			}); err != nil {
				fail(errors.Wrapf(err, "failed to update record name=\"%s\" ip=%s", domain, r.Content))
			}
		}
	}
	// Create before delete, and delete only while a wanted record exists:
	// replacing every IP at once (a selector change) must not leave the name
	// without records, which resolvers cache as NXDOMAIN.
	for _, ip := range want.IPs {
		if present[ip] {
			continue
		}
		log.Debugf("add record name=\"%s\" ip=%s proxied=%v", domain, ip, want.Proxied)
		if !dryRun {
			if _, err := api.CreateDNSRecord(ctx, id, cloudflare.DNSRecord{
				Type:    "A",
				Name:    domain,
				Content: ip,
				Proxied: &want.Proxied,
				TTL:     ttl,
			}); err != nil {
				fail(errors.Wrapf(err, "failed to add record name=\"%s\" ip=%s proxied=%v", domain, ip, want.Proxied))
				continue
			}
		}
		present[ip] = true
	}
	if len(present) == 0 {
		return firstErr
	}
	for _, r := range stale {
		log.Debugf("drop record name=\"%s\" ip=%s", domain, r.Content)
		if !dryRun {
			if err := api.DeleteDNSRecord(ctx, id, r.ID); err != nil {
				fail(errors.Wrapf(err, "failed to drop record name=\"%s\" ip=%s", domain, r.Content))
			}
		}
	}
	return firstErr
}

func getDomains(ctx context.Context, cl kubernetes.Interface) (map[string]Domain, error) {
	hosts := map[string]Domain{}
	svcs := map[string]*Service{}

	ings, err := cl.NetworkingV1().Ingresses(ingressNamespace).List(ctx, metav1.ListOptions{})

	if err != nil {
		return nil, errors.Wrap(err, "failed to get ingress")
	}
	for _, i := range ings.Items {
		// A twin Ingress served by another controller repeats the original's
		// hosts. Hosts are keyed by name and the last Ingress wins, so without
		// this the twin would rewrite the original's records.
		if i.Annotations[annotationPrefix+"ignore"] == "true" {
			log.Debugf("skip ingress=%s/%s: %signore", i.Namespace, i.Name, annotationPrefix)
			continue
		}
		n := i.Spec.Rules[0].HTTP.Paths[0].Backend.Service.Name
		svc := &Service{Name: n, Namespace: i.Namespace}
		if s, ok := svcs[n]; ok {
			svc = s
		} else {
			svcs[n] = svc
		}
		for _, r := range i.Spec.Rules {
			hosts[r.Host] = Domain{Name: r.Host, Service: svc, Flags: map[string]bool{}}
		}
		for _, t := range i.Spec.TLS {
			for _, h := range t.Hosts {
				hosts[h] = Domain{Name: h, Service: svc, Flags: map[string]bool{}}
			}
		}
		for k, v := range i.Annotations {
			if strings.HasPrefix(k, annotationPrefix) {
				if k == annotationPrefix+"node-selector" {
					pp := strings.Split(v, "]")
					log.Debugf("%+v", pp)
					ppp := strings.TrimPrefix(pp[0], "[")
					ns := pp[1]
					for _, vh := range strings.Split(ppp, ",") {
						vhh := strings.TrimSpace(vh)
						if e, ok := hosts[vhh]; ok {
							e.NodeSelector = ns
							hosts[vhh] = e
						}
					}
				} else {
					for _, vh := range strings.Split(v, ",") {
						vhh := strings.TrimSpace(vh)
						if _, ok := hosts[vhh]; ok {
							hosts[vhh].Flags[strings.TrimPrefix(k, annotationPrefix)] = true
						}
					}
				}
			}
		}
	}
	for _, v := range svcs {
		v.IPs, err = getServiceIPs(ctx, cl, v.Name, v.Namespace)
		if err != nil {
			return nil, errors.Wrap(err, "failed to get service ips")
		}
	}
	return hosts, nil

}

func getServiceIPs(ctx context.Context, cl kubernetes.Interface, n string, ns string) ([]string, error) {
	svc, err := cl.CoreV1().Services(ns).Get(ctx, n, metav1.GetOptions{})
	if err != nil {
		return nil, errors.Wrap(err, "failed to find svc")
	}
	opts := metav1.ListOptions{}
	opts.LabelSelector = labels.SelectorFromSet(svc.Spec.Selector).String()
	pods, err := cl.CoreV1().Pods(ns).List(ctx, opts)
	if err != nil {
		return nil, errors.Wrap(err, "failed to list pods")
	}
	nodes := []string{}
	for _, p := range pods.Items {
		if podReady(p) {
			exist := false
			for _, n := range nodes {
				if p.Spec.NodeName == n {
					exist = true
					break
				}
			}
			if !exist {
				nodes = append(nodes, p.Spec.NodeName)
			}
		}
	}
	ips, err := getIPs(ctx, cl, nodes)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get ips for service pods")
	}
	return ips, nil
}

func getNodesIPs(ctx context.Context, cl kubernetes.Interface, selector string) ([]string, error) {
	nodes, err := getNodes(ctx, cl, selector)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get nodes")
	}
	ips, err := getIPs(ctx, cl, nodes)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get ips")
	}
	return ips, nil
}

func getIPs(ctx context.Context, cl kubernetes.Interface, nodes []string) ([]string, error) {

	res := []string{}

	for _, n := range nodes {
		node, err := cl.CoreV1().Nodes().Get(ctx, n, metav1.GetOptions{})
		if err != nil {
			return nil, errors.Wrapf(err, "failed to get node by name=%v", n)
		}
		for _, a := range node.Status.Addresses {
			if a.Type == corev1.NodeAddressType(nodeAddressType) {
				res = append(res, a.Address)
			}
		}
	}

	return res, nil
}

func getNodes(ctx context.Context, cl kubernetes.Interface, selector string) ([]string, error) {
	runNodes, err := getRunningNodes(ctx, cl)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get running nodes")
	}

	selNodes, err := getSelectedNodes(ctx, cl, selector)
	if err != nil {
		return nil, errors.Wrap(err, "failed to get running nodes")
	}

	var nodes []string
	if len(selNodes) == 0 {
		nodes = runNodes
	} else {
		nodes = []string{}
		for _, rn := range runNodes {
			for _, sn := range selNodes {
				if rn == sn {
					nodes = append(nodes, rn)
				}
			}
		}
	}
	return nodes, nil
}

func getRunningNodes(ctx context.Context, cl kubernetes.Interface) ([]string, error) {
	opts := metav1.ListOptions{}
	if podSelector != "" {
		opts.LabelSelector = podSelector
	}
	pods, err := cl.CoreV1().Pods(podNamespace).List(ctx, opts)
	if err != nil {
		return nil, errors.Wrap(err, "failed to list pods")
	}
	nodes := []string{}
	for _, p := range pods.Items {
		if podReady(p) {
			exist := false
			for _, n := range nodes {
				if p.Spec.NodeName == n {
					exist = true
					break
				}
			}
			if !exist {
				nodes = append(nodes, p.Spec.NodeName)
			}
		}
	}
	return nodes, nil
}

func getSelectedNodes(ctx context.Context, cl kubernetes.Interface, selector string) ([]string, error) {
	sel := []string{}
	if nodeSelector != "" {
		sel = append(sel, nodeSelector)
	}
	if selector != "" {
		sel = append(sel, selector)
	}
	if len(sel) == 0 {
		return []string{}, nil
	}
	opts := metav1.ListOptions{}
	opts.LabelSelector = strings.Join(sel, ",")
	nodes, err := cl.CoreV1().Nodes().List(ctx, opts)
	if err != nil {
		return nil, errors.Wrap(err, "failed to list nodes")
	}
	if len(nodes.Items) == 0 {
		return nil, errors.Errorf("no nodes selected")
	}
	res := []string{}
	for _, n := range nodes.Items {
		for _, c := range n.Status.Conditions {
			if c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue {
				res = append(res, n.Name)
			}
		}
	}
	if len(res) == 0 {
		return nil, errors.Errorf("no running nodes")
	}
	return res, nil
}
func getClient() (*kubernetes.Clientset, error) {
	path := os.ExpandEnv(kubeconfig)
	var config *rest.Config
	if _, err := os.Stat(path); err == nil {
		config, err = clientcmd.BuildConfigFromFlags("", path)
		if err != nil {
			return nil, err
		}
	} else {
		config, err = rest.InClusterConfig()
		if err != nil {
			return nil, err
		}
	}
	config.Timeout = 30 * time.Second
	cl, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, err
	}
	return cl, nil
}

func help(err string) {
	println("error: " + err)
}

func init() {
	flag.StringVar(
		&podNamespace,
		"pod-namespace",
		"",
		"pod namespace to be balanced [$POD_NAMESPACE]",
	)
	flag.StringVar(
		&podSelector,
		"pod-selector",
		"app.kubernetes.io/name=ingress-nginx",
		"pod selector to be balanced [$POD_SELECTOR]",
	)
	flag.StringVar(
		&ingressNamespace,
		"ingress-namespace",
		"",
		"ingresses to be balanced [$INGRESS_NAMESPACE]",
	)
	flag.StringVar(
		&nodeSelector,
		"node-selector",
		"",
		"node selector to be balanced, in case if you wish to reduce balancing only to specific nodes [$NODE_SELECTOR]",
	)
	flag.StringVar(
		&nodeAddressType,
		"node-address-type",
		"ExternalIP",
		"node address type to balance to, MUST be InternalIP or ExternalIP [$NODE_ADDRESS_TYPE]",
	)
	flag.StringVar(
		&cfAPIKey,
		"cf-api-key",
		"",
		"Cloudflare API Key [$CF_API_KEY]",
	)
	flag.StringVar(
		&cfAPIEmail,
		"cf-api-email",
		"",
		"Cloudflare API Email [$CF_API_EMAIL]",
	)
	flag.BoolVar(
		&dryRun,
		"dry-run",
		false,
		"dry run mode [$DRY_RUN]",
	)
	flag.BoolVar(
		&daemon,
		"daemon",
		false,
		"daemon mode [$DAEMON]",
	)
	flag.BoolVar(
		&verbose,
		"verbose",
		false,
		"verbose mode [$VERBOSE]",
	)
	flag.BoolVar(
		&jsonLog,
		"json-log",
		false,
		"outputs logs in json [$JSON_LOG]",
	)
	flag.StringVar(
		&kubeconfig,
		"kubeconfig",
		"$HOME/.kube/config",
		"path to kubernetes config file [$KUBECONFIG]",
	)
	flag.IntVar(
		&checkInterval,
		"check-interval",
		30,
		"check interval in seconds [$CHECK_INTERVAL]",
	)
	flag.IntVar(
		&fullCheckInterval,
		"full-check-interval",
		600,
		"full check interval in seconds [$FULL_CHECK_INTERVAL]",
	)
	flag.IntVar(
		&concurrency,
		"concurrency",
		5,
		"number of concurrent dns syncs [$CONCURRENCY]",
	)
}

// podReady: on an unreachable node the pod stays in phase Running forever,
// only its Ready condition drops to False (node lifecycle controller).
func podReady(p corev1.Pod) bool {
	if p.Status.Phase != corev1.PodRunning || p.DeletionTimestamp != nil {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}
