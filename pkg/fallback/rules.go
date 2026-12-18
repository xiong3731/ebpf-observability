// Package fallback 用 CIDR 和端口为未知的网络端点补充身份。
package fallback

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

type ruleConfig struct {
	Name  string `yaml:"name"`
	Label string `yaml:"label"`
	CIDR  string `yaml:"cidr"`
	Port  *int   `yaml:"port"`
}

type fileConfig struct {
	Fallback []ruleConfig `yaml:"fallback"`
}

type Match struct {
	Name  string
	Label string
}

type cidrRule struct {
	prefix netip.Prefix
	match  Match
}

// Rules 在解析完成后只读，可以安全地交给事件处理 goroutine。
type Rules struct {
	cidrs []cidrRule
	ports map[uint16]Match
}

func parse(data []byte) (Rules, error) {
	var config fileConfig
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&config); err != nil {
		return Rules{}, fmt.Errorf("解析 YAML: %w", err)
	}
	if config.Fallback == nil {
		return Rules{}, fmt.Errorf("需要 fallback 列表，清空规则请用 fallback: []")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return Rules{}, fmt.Errorf("解析 YAML: %w", err)
		}
		return Rules{}, fmt.Errorf("规则文件只能包含一个 YAML 文档")
	}

	rules := Rules{ports: make(map[uint16]Match)}
	names := make(map[string]bool)
	for i, rule := range config.Fallback {
		name := strings.TrimSpace(rule.Name)
		label := strings.TrimSpace(rule.Label)
		if name == "" || label == "" {
			return Rules{}, fmt.Errorf("第 %d 条规则需要填写 name 和 label", i+1)
		}
		if names[name] {
			return Rules{}, fmt.Errorf("规则名重复: %q", name)
		}
		names[name] = true
		match := Match{Name: name, Label: label}

		hasCIDR := rule.CIDR != ""
		hasPort := rule.Port != nil
		if hasCIDR == hasPort {
			return Rules{}, fmt.Errorf("规则 %q 必须填写 cidr 或 port 中的一项", name)
		}
		if hasCIDR {
			prefix, err := netip.ParsePrefix(rule.CIDR)
			if err != nil {
				return Rules{}, fmt.Errorf("规则 %q 的 CIDR 无效: %w", name, err)
			}
			rules.cidrs = append(rules.cidrs, cidrRule{prefix: prefix.Masked(), match: match})
			continue
		}

		if *rule.Port < 1 || *rule.Port > 65535 {
			return Rules{}, fmt.Errorf("规则 %q 的端口必须在 1 到 65535 之间", name)
		}
		port := uint16(*rule.Port)
		existing, found := rules.ports[port]
		if !found || name < existing.Name {
			rules.ports[port] = match
		}
	}

	// 把最具体的 CIDR 排在前面。前缀长度相同时按规则名排序。
	sort.Slice(rules.cidrs, func(i, j int) bool {
		left := rules.cidrs[i]
		right := rules.cidrs[j]
		if left.prefix.Bits() == right.prefix.Bits() {
			return left.match.Name < right.match.Name
		}
		return left.prefix.Bits() > right.prefix.Bits()
	})
	return rules, nil
}

// Lookup 先匹配最长 CIDR，再用当前端点的端口精确匹配。
func (r Rules) Lookup(endpoint netip.AddrPort) (Match, bool) {
	ip := endpoint.Addr().Unmap()
	for _, rule := range r.cidrs {
		if rule.prefix.Contains(ip) {
			return rule.match, true
		}
	}
	match, found := r.ports[endpoint.Port()]
	return match, found
}
