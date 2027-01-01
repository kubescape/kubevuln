package ghworkflows

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestContributionPolicyTrustBoundary(t *testing.T) {
	content, err := os.ReadFile("../../.github/workflows/contribution-policy.yaml")
	require.NoError(t, err)
	var workflow struct {
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			If          string            `yaml:"if"`
			Permissions map[string]string `yaml:"permissions"`
			Steps       []map[string]any  `yaml:"steps"`
		} `yaml:"jobs"`
	}
	require.NoError(t, yaml.Unmarshal(content, &workflow))
	require.Equal(t, map[string]string{}, workflow.Permissions)
	require.Len(t, workflow.Jobs, 1)
	job := workflow.Jobs["policy"]
	require.Equal(t, "github.repository_owner == 'kubescape' && vars.CONTRIBUTION_POLICY_START != '' && "+
		"(github.event_name != 'issue_comment' || github.event.comment.user.type != 'Bot')", strings.TrimSpace(job.If))
	require.Equal(t, map[string]string{
		"contents": "read", "issues": "write", "pull-requests": "write", "checks": "write",
	}, job.Permissions)
	// Review the pin and inputs together. Leave assignment-pilot at its default until approval.
	require.Equal(t, []map[string]any{{
		"uses": "kubescape/workflows/.github/actions/contribution-policy@67783bb0d4d170dfd3e4e49703d76dda44e39ca1",
		"with": map[string]any{"start": "${{ vars.CONTRIBUTION_POLICY_START }}"},
	}}, job.Steps)
}
