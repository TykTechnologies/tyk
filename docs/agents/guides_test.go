package agents

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

const (
	profilePath       = ".agents/profile.yaml"
	profileSchemaPath = ".agents/project-profile-v1.schema.json"
	verifySlotPath    = ".agents/verify.yaml"
	verifySchemaPath  = ".agents/verify-slot-v1.schema.json"
	gateScriptPath    = ".agents/review/check.sh"
	topicsDir         = "docs/agents"
	skillsDir         = ".claude/skills"
)

var requiredFiles = []string{
	"AGENTS.md",
	"CLAUDE.md",
	profilePath,
	profileSchemaPath,
	topicsDir + "/testing.md",
	topicsDir + "/compatibility.md",
	topicsDir + "/internals.md",
	topicsDir + "/api-definitions.md",
	topicsDir + "/security.md",
	topicsDir + "/pitfalls.md",
}

type lineLimit struct {
	matches func(string) bool
	max     int
}

var lineLimits = []lineLimit{
	{func(p string) bool { return p == "AGENTS.md" }, 200},
	{func(p string) bool { return p != "AGENTS.md" && path.Base(p) == "AGENTS.md" }, 200},
	{func(p string) bool { return path.Dir(p) == topicsDir && path.Ext(p) == ".md" }, 150},
	{func(p string) bool { return path.Base(p) == "SKILL.md" }, 500},
}

var markdownLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)

var internalLink = regexp.MustCompile(`atlassian\.net/(wiki|browse)/|slack\.com/archives/|app\.slack\.com/`)

const placeholderTicketNumber = "1234"

func checkGuides(repo fs.FS, files []string) []string {
	var problems []string
	for _, name := range requiredFiles {
		if _, err := fs.Stat(repo, name); err != nil {
			problems = append(problems, fmt.Sprintf("%s: required file missing", name))
		}
	}

	ticketKey := ticketKeyPattern(repo)
	for _, name := range guidesAmong(files) {
		problems = append(problems, checkGuide(repo, name, files, ticketKey)...)
	}
	problems = append(problems, checkReadWhenIndex(repo)...)
	problems = append(problems, checkProfile(repo)...)
	problems = append(problems, checkVerifySlot(repo)...)
	problems = append(problems, checkGateScriptLists(repo)...)
	return problems
}

func guidesAmong(files []string) []string {
	var guides []string
	for _, p := range files {
		switch {
		case path.Base(p) == "AGENTS.md", path.Base(p) == "SKILL.md" && strings.HasPrefix(p, skillsDir+"/"):
			guides = append(guides, p)
		case path.Dir(p) == topicsDir && path.Ext(p) == ".md":
			guides = append(guides, p)
		}
	}
	return guides
}

func walkedFiles(repo fs.FS) ([]string, error) {
	var files []string
	err := fs.WalkDir(repo, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		files = append(files, p)
		return nil
	})
	return files, err
}

func trackedFiles(root string, repo fs.FS) ([]string, error) {
	out, err := exec.Command("git", "-C", root, "ls-files", "--cached", "-z").Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	var files []string
	for _, p := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if _, err := fs.Stat(repo, p); err == nil {
			files = append(files, p)
		}
	}
	return files, nil
}

func ticketKeyPattern(repo fs.FS) *regexp.Regexp {
	raw, err := fs.ReadFile(repo, profilePath)
	if err != nil {
		return nil
	}
	var profile struct {
		Jira struct {
			Project string `yaml:"project"`
		} `yaml:"jira"`
	}
	if yaml.Unmarshal(raw, &profile) != nil || profile.Jira.Project == "" {
		return nil
	}
	return regexp.MustCompile(`\b` + regexp.QuoteMeta(profile.Jira.Project) + `-([0-9]+)\b`)
}

func checkReadWhenIndex(repo fs.FS) []string {
	root, err := fs.ReadFile(repo, "AGENTS.md")
	if err != nil {
		return nil
	}
	topics, err := fs.ReadDir(repo, topicsDir)
	if err != nil {
		return nil
	}
	var problems []string
	for _, topic := range topics {
		if topic.IsDir() || path.Ext(topic.Name()) != ".md" {
			continue
		}
		if !strings.Contains(string(root), "("+topicsDir+"/"+topic.Name()+")") {
			problems = append(problems, fmt.Sprintf("AGENTS.md: the Read when index does not link %s/%s", topicsDir, topic.Name()))
		}
	}
	return problems
}

func globPattern(glob string) *regexp.Regexp {
	var pattern strings.Builder
	pattern.WriteString("^")
	for i := 0; i < len(glob); i++ {
		switch {
		case strings.HasPrefix(glob[i:], "**/"):
			pattern.WriteString("(.*/)?")
			i += 2
		case strings.HasPrefix(glob[i:], "**"):
			pattern.WriteString(".*")
			i++
		case glob[i] == '*':
			pattern.WriteString("[^/]*")
		case glob[i] == '?':
			pattern.WriteString("[^/]")
		default:
			pattern.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		}
	}
	pattern.WriteString("$")
	return regexp.MustCompile(pattern.String())
}

func checkGuide(repo fs.FS, name string, files []string, ticketKey *regexp.Regexp) []string {
	content, err := fs.ReadFile(repo, name)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", name, err)}
	}
	var problems []string

	lines := bytes.Count(content, []byte("\n"))
	if len(content) > 0 && !bytes.HasSuffix(content, []byte("\n")) {
		lines++
	}
	for _, limit := range lineLimits {
		if limit.matches(name) && lines > limit.max {
			problems = append(problems, fmt.Sprintf("%s: %d lines, limit %d", name, lines, limit.max))
		}
	}

	if path.Base(name) == "AGENTS.md" {
		claude := path.Join(path.Dir(name), "CLAUDE.md")
		beside, err := fs.ReadFile(repo, claude)
		if err != nil || !strings.Contains(string(beside), "@AGENTS.md") {
			problems = append(problems, fmt.Sprintf("%s: needs a CLAUDE.md with @AGENTS.md beside it", name))
		}
	}

	if path.Dir(name) == topicsDir {
		problems = append(problems, checkTopicHeader(name, content, files)...)
	}

	if ticketKey != nil {
		for _, match := range ticketKey.FindAllStringSubmatch(string(content), -1) {
			if match[1] != placeholderTicketNumber {
				problems = append(problems, fmt.Sprintf("%s: names ticket %s; describe the rule instead", name, match[0]))
			}
		}
	}
	for _, link := range internalLink.FindAllString(string(content), -1) {
		problems = append(problems, fmt.Sprintf("%s: links an internal page (%s); state the fact in the guide", name, link))
	}

	problems = append(problems, checkNamedPaths(name, content, files)...)

	for _, target := range relativeLinks(content) {
		resolved := path.Join(path.Dir(name), target)
		if _, err := fs.Stat(repo, resolved); err != nil {
			problems = append(problems, fmt.Sprintf("%s: link %s does not resolve", name, target))
		}
	}
	return problems
}

var codeSpan = regexp.MustCompile("`([A-Za-z0-9_.][A-Za-z0-9_./-]*)`")

// checkNamedPaths reports a path in backticks whose first segment is a top-level entry of this repository but which
// names no tracked file or folder, from the root or from the guide's own folder, so a renamed or deleted file cannot
// leave a guide pointing at it. A path in another repository is written owner/name:path and is not checked; neither
// is a bare file name, nor an untracked dotfile such as .env.
func checkNamedPaths(name string, content []byte, files []string) []string {
	topLevel := map[string]bool{}
	for _, f := range files {
		first, _, _ := strings.Cut(f, "/")
		topLevel[first] = true
	}
	exists := func(p string) bool {
		return slices.ContainsFunc(files, func(f string) bool { return f == p || strings.HasPrefix(f, p+"/") })
	}
	var problems []string
	inFence := false
	for line := range strings.SplitSeq(string(content), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		for _, match := range codeSpan.FindAllStringSubmatch(line, -1) {
			named := strings.TrimSuffix(match[1], "/")
			first, _, _ := strings.Cut(named, "/")
			if !strings.Contains(named, "/") || !topLevel[first] || strings.Contains(named, "..") {
				continue
			}
			if !exists(named) && !exists(path.Join(path.Dir(name), named)) {
				problems = append(problems, fmt.Sprintf("%s: names %s, which does not exist", name, named))
			}
		}
	}
	return problems
}

func checkTopicHeader(name string, content []byte, files []string) []string {
	header, ok := frontMatter(content)
	if !ok {
		return []string{fmt.Sprintf("%s: needs a front matter header with description and paths", name)}
	}
	var fields struct {
		Description string   `yaml:"description"`
		Paths       []string `yaml:"paths"`
	}
	if err := yaml.Unmarshal(header, &fields); err != nil {
		return []string{fmt.Sprintf("%s: front matter: %v", name, err)}
	}
	var problems []string
	if strings.TrimSpace(fields.Description) == "" {
		problems = append(problems, fmt.Sprintf("%s: front matter has no description", name))
	}
	if len(fields.Paths) == 0 {
		problems = append(problems, fmt.Sprintf("%s: front matter has no paths", name))
	}
	for _, glob := range fields.Paths {
		matcher := globPattern(glob)
		if !slices.ContainsFunc(files, matcher.MatchString) {
			problems = append(problems, fmt.Sprintf("%s: paths entry %q matches no file", name, glob))
		}
	}
	return problems
}

func frontMatter(content []byte) ([]byte, bool) {
	scanner := bufio.NewScanner(bytes.NewReader(content))
	if !scanner.Scan() || scanner.Text() != "---" {
		return nil, false
	}
	var header bytes.Buffer
	for scanner.Scan() {
		if scanner.Text() == "---" {
			return header.Bytes(), true
		}
		header.WriteString(scanner.Text())
		header.WriteByte('\n')
	}
	return nil, false
}

func relativeLinks(content []byte) []string {
	var links []string
	inFence := false
	for line := range strings.SplitSeq(string(content), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		for _, match := range markdownLink.FindAllStringSubmatch(line, -1) {
			target, _, _ := strings.Cut(match[1], "#")
			if target == "" || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") || strings.HasPrefix(target, "/") {
				continue
			}
			links = append(links, target)
		}
	}
	return links
}

// validateAgainstSchema checks a YAML file against a JSON schema; both are read from repo. A missing file is not
// a problem here: required files are checked elsewhere.
func validateAgainstSchema(repo fs.FS, docPath, schemaPath string) []string {
	raw, err := fs.ReadFile(repo, docPath)
	if err != nil {
		return nil
	}
	schemaText, err := fs.ReadFile(repo, schemaPath)
	if err != nil {
		return nil
	}

	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return []string{fmt.Sprintf("%s: %v", docPath, err)}
	}
	asJSON, err := json.Marshal(doc)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", docPath, err)}
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(asJSON))
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", docPath, err)}
	}
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaText))
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", schemaPath, err)}
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(schemaPath, schemaDoc); err != nil {
		return []string{fmt.Sprintf("%s: %v", schemaPath, err)}
	}
	schema, err := compiler.Compile(schemaPath)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", schemaPath, err)}
	}
	if err := schema.Validate(instance); err != nil {
		return []string{fmt.Sprintf("%s does not match %s: %v", docPath, schemaPath, err)}
	}
	return nil
}

func checkVerifySlot(repo fs.FS) []string {
	return validateAgainstSchema(repo, verifySlotPath, verifySchemaPath)
}

var gateScriptList = regexp.MustCompile(`(?m)^(SYSTEMIC|PAIRED)=\$\{KV_[A-Z]+:-'([^']*)'\}$`)

// checkGateScriptLists keeps check.sh's default lists equal to the profile's: the script needs only gh and jq, so it
// cannot read the YAML itself.
func checkGateScriptLists(repo fs.FS) []string {
	script, err := fs.ReadFile(repo, gateScriptPath)
	if err != nil {
		return nil
	}
	raw, err := fs.ReadFile(repo, profilePath)
	if err != nil {
		return nil
	}
	var profile struct {
		Repositories []string `yaml:"repositories"`
		Review       struct {
			KnownFailingChecks []struct {
				Name string `yaml:"name"`
			} `yaml:"known_failing_checks"`
			PairedRepos []string `yaml:"paired_repos"`
		} `yaml:"review"`
	}
	if err := yaml.Unmarshal(raw, &profile); err != nil {
		return nil // checkProfile reports it
	}

	lists := map[string]string{}
	for _, match := range gateScriptList.FindAllStringSubmatch(string(script), -1) {
		lists[match[1]] = match[2]
	}
	var known []string
	for _, check := range profile.Review.KnownFailingChecks {
		known = append(known, check.Name)
	}
	paired := append(slices.Clone(profile.Repositories), profile.Review.PairedRepos...)

	var problems []string
	for _, list := range []struct {
		name, source    string
		script, profile []string
	}{
		{"SYSTEMIC", "review.known_failing_checks", strings.FieldsFunc(lists["SYSTEMIC"], func(r rune) bool { return r == '|' }), known},
		{"PAIRED", "repositories and review.paired_repos", strings.Fields(lists["PAIRED"]), paired},
	} {
		slices.Sort(list.script)
		slices.Sort(list.profile)
		if fromProfile := slices.Compact(list.profile); !slices.Equal(list.script, fromProfile) {
			problems = append(problems, fmt.Sprintf("%s: %s lists %v, the profile's %s %v", gateScriptPath, list.name, list.script, list.source, fromProfile))
		}
	}
	return problems
}

func checkProfile(repo fs.FS) []string {
	raw, err := fs.ReadFile(repo, profilePath)
	if err != nil {
		return nil
	}
	if problems := validateAgainstSchema(repo, profilePath, profileSchemaPath); len(problems) > 0 {
		return problems
	}

	var fields struct {
		Docs       map[string]string              `yaml:"docs"`
		Slots      map[string]string              `yaml:"slots"`
		Extensions map[string]map[string][]string `yaml:"extensions"`
		Review     struct {
			GateScript string `yaml:"gate_script"`
		} `yaml:"review"`
	}
	if err := yaml.Unmarshal(raw, &fields); err != nil {
		return []string{fmt.Sprintf("%s: %v", profilePath, err)}
	}
	var problems []string
	for key, target := range fields.Docs {
		if key == "public" {
			continue
		}
		if _, err := fs.Stat(repo, strings.TrimSuffix(target, "/")); err != nil {
			problems = append(problems, fmt.Sprintf("%s: docs.%s %s does not exist", profilePath, key, target))
		}
	}
	if script := fields.Review.GateScript; script != "" {
		if _, err := fs.Stat(repo, script); err != nil {
			problems = append(problems, fmt.Sprintf("%s: review.gate_script %s does not exist", profilePath, script))
		}
	}
	for stage, skill := range fields.Slots {
		if strings.Contains(skill, ":") {
			continue
		}
		if _, err := fs.Stat(repo, path.Join(skillsDir, skill, "SKILL.md")); err != nil {
			problems = append(problems, fmt.Sprintf("%s: slots.%s names %s, which is not in %s", profilePath, stage, skill, skillsDir))
		}
	}
	for stage, points := range fields.Extensions {
		for point, skills := range points {
			for _, skill := range skills {
				if strings.Contains(skill, ":") {
					continue
				}
				if _, err := fs.Stat(repo, path.Join(skillsDir, skill, "SKILL.md")); err != nil {
					problems = append(problems, fmt.Sprintf("%s: extensions.%s.%s names %s, which is not in %s", profilePath, stage, point, skill, skillsDir))
				}
			}
		}
	}
	return problems
}

func TestRepositoryAgentGuidesHoldTogether(t *testing.T) {
	const root = "../.."
	repo := os.DirFS(root)
	files, err := trackedFiles(root, repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range checkGuides(repo, files) {
		t.Error(problem)
	}
}

const rootGuide = "# Guide\n\nStart with `/tyk-engineering:implement TT-1234`.\n\n" +
	"[testing](docs/agents/testing.md) [compatibility](docs/agents/compatibility.md) " +
	"[internals](docs/agents/internals.md) [api-definitions](docs/agents/api-definitions.md) [security](docs/agents/security.md) [pitfalls](docs/agents/pitfalls.md)\n"

func validRepository(t *testing.T) fstest.MapFS {
	t.Helper()
	schema, err := os.ReadFile("../../" + profileSchemaPath)
	if err != nil {
		t.Fatal(err)
	}
	verifySchema, err := os.ReadFile("../../" + verifySchemaPath)
	if err != nil {
		t.Fatal(err)
	}
	topic := "---\ndescription: When to read it.\npaths: [\"gateway/**\"]\n---\n\n# Topic\n"
	repo := fstest.MapFS{
		"AGENTS.md":         {Data: []byte(rootGuide)},
		"CLAUDE.md":         {Data: []byte("@AGENTS.md\n")},
		"gateway/AGENTS.md": {Data: []byte("# Gateway\n")},
		"gateway/CLAUDE.md": {Data: []byte("@AGENTS.md\n")},
		profileSchemaPath:   {Data: schema},
		verifySchemaPath:    {Data: verifySchema},
		profilePath: {Data: []byte(`schema: project-profile-v1
contract_version: 2
product: Tyk Gateway
jira: {project: TT}
repositories: [TykTechnologies/tyk]
base_branches: [master]
docs: {guide: AGENTS.md, topics: docs/agents/}
slots: {verify: gateway-verify-extra}
`)},
		skillsDir + "/gateway-verify-extra/SKILL.md": {Data: []byte("# Verify\n")},
		"gateway/mw_auth_key.go":                     {Data: []byte("package gateway\n")},
	}
	for _, name := range []string{"testing", "compatibility", "internals", "api-definitions", "security", "pitfalls"} {
		repo[topicsDir+"/"+name+".md"] = &fstest.MapFile{Data: []byte(topic)}
	}
	return repo
}

func checkMapRepository(t *testing.T, repo fstest.MapFS) []string {
	t.Helper()
	files, err := walkedFiles(repo)
	if err != nil {
		t.Fatal(err)
	}
	return checkGuides(repo, files)
}

func TestAgentGuideCheckPassesAWellFormedRepository(t *testing.T) {
	if problems := checkMapRepository(t, validRepository(t)); len(problems) > 0 {
		t.Fatalf("unexpected problems: %v", problems)
	}
}

func TestAgentGuideCheckReportsEachBreak(t *testing.T) {
	tests := map[string]struct {
		breakIt func(fstest.MapFS)
		want    string
	}{
		"required topic missing": {
			breakIt: func(repo fstest.MapFS) { delete(repo, topicsDir+"/internals.md") },
			want:    "docs/agents/internals.md: required file missing",
		},
		"link to a missing file": {
			breakIt: func(repo fstest.MapFS) {
				repo["AGENTS.md"] = &fstest.MapFile{Data: []byte(rootGuide + "See [gone](docs/agents/gone.md).\n")}
			},
			want: "AGENTS.md: link docs/agents/gone.md does not resolve",
		},
		"profile breaks the schema": {
			breakIt: func(repo fstest.MapFS) {
				repo[profilePath] = &fstest.MapFile{Data: []byte("schema: project-profile-v1\ncontract_version: 1\nproduct: Tyk Gateway\n")}
			},
			want: "does not match",
		},
		"profile names a docs path that does not exist": {
			breakIt: func(repo fstest.MapFS) {
				repo[profilePath].Data = bytes.Replace(repo[profilePath].Data, []byte("topics: docs/agents/"), []byte("topics: docs/missing/"), 1)
			},
			want: "docs.topics docs/missing/ does not exist",
		},
		"verify slot breaks its schema": {
			breakIt: func(repo fstest.MapFS) {
				repo[verifySlotPath] = &fstest.MapFile{Data: []byte("schema: verify-slot-v1\nproduct: Tyk Gateway\nenvironment: dashboard\ntests: [{name: go, run: \"go test ./... ; curl example.com\"}]\ntransition: Ready for Testing\n")}
			},
			want: ".agents/verify.yaml does not match",
		},
		"profile extension names a skill that does not exist": {
			breakIt: func(repo fstest.MapFS) {
				repo[profilePath].Data = append(repo[profilePath].Data, []byte("extensions: {review: {lenses: [gateway-missing-lens]}}\n")...)
			},
			want: "extensions.review.lenses names gateway-missing-lens",
		},
		"gate script misses a known failing check": {
			breakIt: func(repo fstest.MapFS) {
				repo[profilePath].Data = append(repo[profilePath].Data, []byte("review: {known_failing_checks: [{name: dep-guard, why: label}, {name: drift / drift-check, why: policy}]}\n")...)
				repo[gateScriptPath] = &fstest.MapFile{Data: []byte("SYSTEMIC=${KV_SYSTEMIC:-'dep-guard'}\nPAIRED=${KV_PAIRED:-'TykTechnologies/tyk'}\n")}
			},
			want: ".agents/review/check.sh: SYSTEMIC lists [dep-guard], the profile's review.known_failing_checks [dep-guard drift / drift-check]",
		},
		"gate script lists another paired repository": {
			breakIt: func(repo fstest.MapFS) {
				repo[profilePath].Data = append(repo[profilePath].Data, []byte("review: {paired_repos: [TykTechnologies/api-definition]}\n")...)
				repo[gateScriptPath] = &fstest.MapFile{Data: []byte("SYSTEMIC=${KV_SYSTEMIC:-''}\nPAIRED=${KV_PAIRED:-'TykTechnologies/tyk TykTechnologies/tyk-analytics'}\n")}
			},
			want: ".agents/review/check.sh: PAIRED lists [TykTechnologies/tyk TykTechnologies/tyk-analytics], the profile's repositories and review.paired_repos [TykTechnologies/api-definition TykTechnologies/tyk]",
		},
		"profile names a skill that does not exist": {
			breakIt: func(repo fstest.MapFS) {
				repo[profilePath].Data = bytes.Replace(repo[profilePath].Data, []byte("verify: gateway-verify-extra"), []byte("verify: gateway-missing"), 1)
			},
			want: "slots.verify names gateway-missing",
		},
		"root guide too long": {
			breakIt: func(repo fstest.MapFS) {
				repo["AGENTS.md"] = &fstest.MapFile{Data: bytes.Repeat([]byte("line\n"), 201)}
			},
			want: "AGENTS.md: 201 lines, limit 200",
		},
		"topic too long": {
			breakIt: func(repo fstest.MapFS) {
				repo[topicsDir+"/testing.md"].Data = append(repo[topicsDir+"/testing.md"].Data, bytes.Repeat([]byte("line\n"), 150)...)
			},
			want: "docs/agents/testing.md: 156 lines, limit 150",
		},
		"skill too long": {
			breakIt: func(repo fstest.MapFS) {
				repo[skillsDir+"/gateway-verify-extra/SKILL.md"].Data = bytes.Repeat([]byte("line\n"), 501)
			},
			want: "SKILL.md: 501 lines, limit 500",
		},
		"folder guide without CLAUDE.md": {
			breakIt: func(repo fstest.MapFS) { delete(repo, "gateway/CLAUDE.md") },
			want:    "gateway/AGENTS.md: needs a CLAUDE.md with @AGENTS.md beside it",
		},
		"CLAUDE.md that does not load the guide": {
			breakIt: func(repo fstest.MapFS) { repo["gateway/CLAUDE.md"].Data = []byte("# Gateway\n") },
			want:    "gateway/AGENTS.md: needs a CLAUDE.md with @AGENTS.md beside it",
		},
		"topic without a header": {
			breakIt: func(repo fstest.MapFS) { repo[topicsDir+"/compatibility.md"].Data = []byte("# Compatibility\n") },
			want:    "docs/agents/compatibility.md: needs a front matter header",
		},
		"topic missing from the Read when index": {
			breakIt: func(repo fstest.MapFS) {
				repo["AGENTS.md"].Data = bytes.Replace(repo["AGENTS.md"].Data, []byte("[internals](docs/agents/internals.md)"), nil, 1)
			},
			want: "AGENTS.md: the Read when index does not link docs/agents/internals.md",
		},
		"topic paths entry that matches no file": {
			breakIt: func(repo fstest.MapFS) {
				repo[topicsDir+"/testing.md"].Data = []byte("---\ndescription: When to read it.\npaths: [\"gateway/**\", \"portal/**\"]\n---\n# Testing\n")
			},
			want: `docs/agents/testing.md: paths entry "portal/**" matches no file`,
		},
		"guide naming a ticket": {
			breakIt: func(repo fstest.MapFS) {
				repo["gateway/AGENTS.md"].Data = []byte("# Gateway\n\nSee TT-9999999 for why.\n")
			},
			want: "gateway/AGENTS.md: names ticket TT-9999999",
		},
		"guide linking an internal page": {
			breakIt: func(repo fstest.MapFS) {
				repo[topicsDir+"/compatibility.md"].Data = append(repo[topicsDir+"/compatibility.md"].Data, []byte("Background: https://example.atlassian.net/wiki/spaces/EN/pages/1\n")...)
			},
			want: "docs/agents/compatibility.md: links an internal page",
		},
		"guide names a repository path that does not exist": {
			breakIt: func(repo fstest.MapFS) {
				repo[topicsDir+"/compatibility.md"].Data = append(repo[topicsDir+"/compatibility.md"].Data, []byte("Handlers live in `gateway/mw_auth_key.go` and `gateway/gone.go`, beside `TykTechnologies/tyk-analytics:dashboard/api.go`.\n")...)
			},
			want: "docs/agents/compatibility.md: names gateway/gone.go, which does not exist",
		},
		"profile names a gate script that does not exist": {
			breakIt: func(repo fstest.MapFS) {
				repo[profilePath].Data = append(repo[profilePath].Data, []byte("review: {gate_script: .agents/review/check.sh}\n")...)
			},
			want: "review.gate_script .agents/review/check.sh does not exist",
		},
		"topic header without paths": {
			breakIt: func(repo fstest.MapFS) {
				repo[topicsDir+"/compatibility.md"].Data = []byte("---\ndescription: When to read it.\n---\n# Compatibility\n")
			},
			want: "docs/agents/compatibility.md: front matter has no paths",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			repo := validRepository(t)
			tc.breakIt(repo)
			problems := checkMapRepository(t, repo)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.want) }) {
				t.Fatalf("want a problem containing %q, got %v", tc.want, problems)
			}
		})
	}
}
