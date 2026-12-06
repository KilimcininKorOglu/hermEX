package observability

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// NamedStream holds one Prometheus text exposition response scraped from a
// specific daemon instance in the cluster.
type NamedStream struct {
	Service string
	NodeID  int
	Body    []byte
}

// MergePrometheusStreams parses per-daemon Prometheus exposition streams, tags
// samples with service and node_id labels when missing, merges extraFamilies, and
// emits valid deduplicated Prometheus 0.0.4 text format.
func MergePrometheusStreams(streams []NamedStream, extraFamilies []*dto.MetricFamily) ([]byte, error) {
	merged := make(map[string]*dto.MetricFamily)
	parser := expfmt.NewTextParser(model.UTF8Validation)

	for _, st := range streams {
		if len(bytes.TrimSpace(st.Body)) == 0 {
			continue
		}
		fams, err := parser.TextToMetricFamilies(bytes.NewReader(st.Body))
		if err != nil {
			return nil, fmt.Errorf("observability: parse metrics for %s: %w", st.Service, err)
		}
		for name, fam := range fams {
			tagFamilyLabels(fam, st.Service, st.NodeID)
			mergeFamily(merged, name, fam)
		}
	}
	for _, fam := range extraFamilies {
		if fam == nil || fam.GetName() == "" {
			continue
		}
		mergeFamily(merged, fam.GetName(), fam)
	}
	return encodeMergedFamilies(merged)
}

func tagFamilyLabels(fam *dto.MetricFamily, service string, nodeID int) {
	nodeStr := strconv.Itoa(nodeID)
	for _, m := range fam.Metric {
		m.Label = ensureLabel(m.Label, "service", service)
		m.Label = ensureLabel(m.Label, "node_id", nodeStr)
	}
}

func ensureLabel(labels []*dto.LabelPair, name, value string) []*dto.LabelPair {
	for _, lp := range labels {
		if lp.GetName() == name {
			return labels
		}
	}
	n := name
	v := value
	return append(labels, &dto.LabelPair{Name: &n, Value: &v})
}

func mergeFamily(dst map[string]*dto.MetricFamily, name string, src *dto.MetricFamily) {
	existing, ok := dst[name]
	if !ok {
		dst[name] = &dto.MetricFamily{
			Name:   src.Name,
			Help:   src.Help,
			Type:   src.Type,
			Metric: append([]*dto.Metric(nil), src.Metric...),
		}
		return
	}
	existing.Metric = append(existing.Metric, src.Metric...)
}

func encodeMergedFamilies(merged map[string]*dto.MetricFamily) ([]byte, error) {
	names := make([]string, 0, len(merged))
	for name := range merged {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	for _, name := range names {
		if _, err := expfmt.MetricFamilyToText(&buf, merged[name]); err != nil {
			return nil, fmt.Errorf("observability: encode family %s: %w", name, err)
		}
	}
	return buf.Bytes(), nil
}

// GaugeSample describes one gauge sample emitted in cluster aggregate metrics.
type GaugeSample struct {
	Labels map[string]string
	Value  float64
}

// BuildGaugeFamily constructs a dto.MetricFamily of type GAUGE for federation.
func BuildGaugeFamily(name, help string, samples []GaugeSample) *dto.MetricFamily {
	tp := dto.MetricType_GAUGE
	fam := &dto.MetricFamily{
		Name:   &name,
		Help:   &help,
		Type:   &tp,
		Metric: make([]*dto.Metric, 0, len(samples)),
	}
	for _, s := range samples {
		val := s.Value
		fam.Metric = append(fam.Metric, &dto.Metric{
			Label: sortedLabelPairs(s.Labels),
			Gauge: &dto.Gauge{Value: &val},
		})
	}
	return fam
}

func sortedLabelPairs(m map[string]string) []*dto.LabelPair {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*dto.LabelPair, 0, len(keys))
	for _, k := range keys {
		nk := strings.TrimSpace(k)
		nv := m[k]
		out = append(out, &dto.LabelPair{Name: &nk, Value: &nv})
	}
	return out
}
