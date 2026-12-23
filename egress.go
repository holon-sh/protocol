package protocol

import (
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// PublicNetworks leave out the special-purpose address space in [RFC 6890 §2.2] and the IPv6 documentation range in
// [RFC 9637 §6].
//
// [RFC 6890 §2.2]: https://www.rfc-editor.org/rfc/rfc6890.html#section-2.2
// [RFC 9637 §6]: https://www.rfc-editor.org/rfc/rfc9637.html#section-6
var PublicNetworks = []PublicNetwork{
	{"0.0.0.0/0", []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
	}},
	{"2000::/3", []string{"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"}},
}

type PublicNetwork struct {
	CIDR   string
	Except []string
}

func PublicAddress(address netip.Addr) bool {
	address = address.Unmap()
	contains := func(prefix string) bool { return netip.MustParsePrefix(prefix).Contains(address) }
	index := slices.IndexFunc(PublicNetworks, func(network PublicNetwork) bool { return contains(network.CIDR) })
	return index >= 0 && !slices.ContainsFunc(PublicNetworks[index].Except, contains)
}

func NormalizeEgressHost(host string) (string, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		if !PublicAddress(address) {
			return "", errors.New("egress requires a public destination IP")
		}
		return address.Unmap().String(), nil
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	domain := strings.TrimSuffix(name, ".")
	if !strings.ContainsAny(name, "abcdefghijklmnopqrstuvwxyz") || len(domain) > 253 || !strings.Contains(domain, ".") ||
		slices.ContainsFunc(strings.Split(domain, "."), func(label string) bool { return !ValidDNSLabel(label) }) {
		return "", errors.New("egress requires exact DNS hostnames or IP addresses")
	}
	return name, nil
}

func (policy *Egress) UnmarshalJSON(data []byte) error {
	type plainEgress Egress
	var decoded plainEgress
	if err := DecodeJSONNonNull(data, &decoded); err != nil {
		return err
	}
	var err error
	*policy, err = Egress(decoded).Normalize()
	return err
}

func (policy Egress) Normalize() (Egress, error) {
	if policy == nil {
		return nil, nil
	}
	hosts := map[Template][]int32{}
	for _, destination := range policy {
		host := destination.Host
		if len(TemplateInputs(host)) == 0 {
			var err error
			if host, err = NormalizeEgressHost(host); err != nil {
				return nil, err
			}
		}
		if len(destination.Ports) == 0 {
			return nil, errors.New("egress destinations require a nonempty ports list")
		}
		if slices.ContainsFunc(destination.Ports, func(port int32) bool { return !ValidPort(int(port)) }) {
			return nil, errors.New("egress ports must be TCP port numbers from 1 to 65535")
		}
		hosts[host] = append(hosts[host], destination.Ports...)
	}
	normalized := make(Egress, 0, len(hosts))
	for _, host := range slices.Sorted(maps.Keys(hosts)) {
		ports := hosts[host]
		slices.Sort(ports)
		normalized = append(normalized, EgressDestination{Host: host, Ports: slices.Compact(ports)})
	}
	return normalized, nil
}

// Validate checks the hosts against the app's inputs. Hosts land in network policy, so a placeholder may name only a
// declared, non-secret input, and each host must be valid with every placeholder replaced by a DNS name.
func (policy Egress) Validate(env map[string]Input) error {
	declared := func(name string) (string, bool) {
		input, ok := env[name]
		return "holon.invalid", ok && !input.IsSecret
	}
	for _, destination := range policy {
		host, complete := Expand(destination.Host, declared)
		if !complete {
			return errors.New("egress hosts may name only declared, non-secret inputs")
		}
		if _, err := NormalizeEgressHost(host); err != nil {
			return err
		}
	}
	return nil
}

func (policy Egress) Endpoints() []string {
	var endpoints []string
	for _, destination := range policy {
		for _, port := range destination.Ports {
			endpoints = append(endpoints, net.JoinHostPort(destination.Host, strconv.Itoa(int(port))))
		}
	}
	return endpoints
}
