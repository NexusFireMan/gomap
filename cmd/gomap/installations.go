package gomap

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/NexusFireMan/gomap/v2/pkg/output"
)

type gomapInstallation struct {
	Path             string
	DisplayPath      string
	Active           bool
	InPath           bool
	Exists           bool
	Version          string
	PackageManaged   bool
	PackageName      string
	OwnershipUnknown bool
	ProbableSource   string
	RemovalSupported bool
}

func RunDoctor() error {
	installs, err := detectGomapInstallations()
	if err != nil {
		return err
	}
	return printDoctorReport(installs)
}

func printDoctorReport(installs []gomapInstallation) error {
	output.PrintBanner()
	fmt.Printf("%s\n", output.Bold("Doctor"))
	if len(installs) == 0 {
		fmt.Printf("%s\n", output.StatusWarn("No gomap installations were found in PATH or common locations"))
		return nil
	}

	var activeInst *gomapInstallation
	for _, inst := range installs {
		if inst.Active {
			activeInst = &inst
			break
		}
	}
	fmt.Printf("%s\n", output.Bold("Summary"))
	if activeInst == nil {
		fmt.Printf("  active binary:  %s\n", output.Warning("not found in PATH"))
	} else {
		fmt.Printf("  active binary:  %s\n", output.Highlight(activeInst.DisplayPath))
		fmt.Printf("  active version: %s\n", fallbackDoctorValue(activeInst.Version))
		fmt.Printf("  active source:  %s\n", fallbackDoctorValue(activeInst.ProbableSource))
	}

	fmt.Printf("%s\n", output.Bold("Detected Installations"))
	for _, inst := range installs {
		label := "copy"
		if inst.Active {
			label = "active"
		} else if inst.InPath {
			label = "path copy"
		}
		fmt.Printf("  %s: %s\n", padDoctorLabel(label), output.Info(inst.DisplayPath))
		fmt.Printf("    version: %s\n", fallbackDoctorValue(inst.Version))
		fmt.Printf("    source:  %s\n", fallbackDoctorValue(inst.ProbableSource))
		if inst.PackageManaged {
			fmt.Printf("    package: %s\n", fallbackDoctorValue(inst.PackageName))
		}
		if inst.OwnershipUnknown {
			fmt.Printf("    package: %s\n", output.Warning("ownership check failed; automatic removal disabled"))
		}
		if inst.PackageManaged {
			fmt.Printf("    remove:  %s\n", output.Warning("managed by package manager; use sudo apt remove gomap"))
		} else if inst.RemovalSupported {
			fmt.Printf("    remove:  %s\n", output.Info("can be removed by gomap --remove"))
		} else {
			fmt.Printf("    remove:  %s\n", output.Warning("manual cleanup may be required"))
		}
	}

	if hasPATHShadowing(installs) {
		fmt.Printf("%s\n", output.StatusWarn("Multiple gomap binaries are present in PATH; older copies may shadow the packaged one"))
		fmt.Printf("%s\n", output.Info("Run `which -a gomap` and keep the intended installation first in PATH"))
	} else if hasAdditionalCopies(installs) {
		fmt.Printf("%s\n", output.StatusWarn("Additional gomap copies were found outside the active command path"))
		fmt.Printf("%s\n", output.Info("Use `gomap --remove` to clean removable copies or keep them if they are intentional"))
	}

	return nil
}

func RemoveGomap() error {
	installs, err := detectGomapInstallations()
	if err != nil {
		return err
	}
	return removeDetectedInstallations(installs, tryRemoveFromPath)
}

func removeDetectedInstallations(installs []gomapInstallation, remove func(string) bool) error {
	fmt.Println(output.Warning("⚠ Removing gomap from your system..."))
	fmt.Println("")
	if len(installs) == 0 {
		fmt.Println(output.Warning("⚠ Could not find gomap installation in PATH or common locations"))
		fmt.Println(output.Info("Try `gomap --doctor` or `which -a gomap` to inspect your environment"))
		return fmt.Errorf("gomap not found")
	}

	var removed []string
	var skipped []gomapInstallation
	var failed []string

	for _, inst := range installs {
		if inst.PackageManaged {
			skipped = append(skipped, inst)
			continue
		}
		if !inst.RemovalSupported || inst.OwnershipUnknown {
			fmt.Printf("%s\n", output.StatusWarn(fmt.Sprintf("Skipping %s: identity or package ownership not established; manual review required", inst.DisplayPath)))
			continue
		}
		if remove(inst.Path) {
			removed = append(removed, inst.DisplayPath)
		} else {
			failed = append(failed, inst.DisplayPath)
		}
	}

	for _, path := range removed {
		fmt.Printf("%s\n", output.StatusOK(fmt.Sprintf("Removed gomap from %s", output.Highlight(path))))
	}

	for _, inst := range skipped {
		fmt.Printf("%s\n", output.StatusWarn(fmt.Sprintf("Skipping %s because it is managed by %s", output.Highlight(inst.DisplayPath), output.Highlight(inst.PackageName))))
	}
	if len(skipped) > 0 {
		fmt.Printf("%s\n", output.Info("Use `sudo apt remove gomap` to remove the package-managed installation"))
	}
	if len(failed) > 0 {
		return fmt.Errorf("failed to remove gomap copies: %s", strings.Join(failed, ", "))
	}

	if len(removed) == 0 {
		if len(skipped) > 0 {
			return fmt.Errorf("only package-managed installations found")
		}
		return fmt.Errorf("no removable gomap copies found")
	}
	return nil
}

func detectGomapInstallations() ([]gomapInstallation, error) {
	candidates := candidateBinaryPaths()
	activePath, _ := exec.LookPath("gomap")
	pathSet := pathBinarySet()
	return inspectGomapInstallations(candidates, activePath, pathSet, readBinaryVersion, packageOwner), nil
}

func inspectGomapInstallations(candidates []string, activePath string, pathSet map[string]bool,
	readVersion func(string) (string, error), owner func(string) (string, bool, error),
) []gomapInstallation {
	activeEval := resolvedInstallationPath(activePath)

	seen := map[string]bool{}
	installs := make([]gomapInstallation, 0, len(candidates))

	for _, candidate := range candidates {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		resolved := resolvedInstallationPath(candidate)
		if resolved == "" || seen[resolved] {
			continue
		}
		if info, err := os.Stat(resolved); err != nil || !info.Mode().IsRegular() {
			continue
		}
		seen[resolved] = true

		version, versionErr := readVersion(resolved)
		if versionErr != nil {
			version = ""
		}
		pkgName, pkgManaged, ownerErr := owner(resolved)
		installs = append(installs, gomapInstallation{
			Path:             resolved,
			DisplayPath:      displayPath(resolved),
			Active:           resolved == activeEval,
			InPath:           pathSet[resolved] || pathSet[candidate],
			Exists:           true,
			Version:          version,
			PackageManaged:   pkgManaged,
			PackageName:      pkgName,
			OwnershipUnknown: ownerErr != nil,
			ProbableSource:   probableInstallSource(resolved, pkgManaged, pkgName),
			RemovalSupported: !pkgManaged && ownerErr == nil && versionErr == nil && version != "",
		})
	}

	return installs
}

func resolvedInstallationPath(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return ""
	}
	return resolved
}

func pathBinarySet() map[string]bool {
	out := map[string]bool{}
	if pathEnv := os.Getenv("PATH"); pathEnv != "" {
		for _, dir := range filepath.SplitList(pathEnv) {
			bin := filepath.Join(dir, "gomap")
			out[bin] = true
			if resolved := resolvedInstallationPath(bin); resolved != "" {
				out[resolved] = true
			}
		}
	}
	return out
}

func candidateBinaryPaths() []string {
	paths := []string{}
	add := func(path string) {
		if strings.TrimSpace(path) == "" {
			return
		}
		paths = append(paths, path)
	}

	if pathEnv := os.Getenv("PATH"); pathEnv != "" {
		for _, dir := range filepath.SplitList(pathEnv) {
			add(filepath.Join(dir, "gomap"))
		}
	}

	add("/usr/local/bin/gomap")
	add("/usr/bin/gomap")

	if home, err := os.UserHomeDir(); err == nil {
		add(filepath.Join(home, ".local", "bin", "gomap"))
		add(filepath.Join(home, "bin", "gomap"))
		add(filepath.Join(home, "go", "bin", "gomap"))
	}

	if gobin, err := resolveGoInstalledBinaryPath(); err == nil {
		add(gobin)
	}

	return paths
}

func packageOwner(path string) (string, bool, error) {
	data, stderr, err := runDiagnosticCommand(packageQueryTimeout, "dpkg", "-S", "--", path)
	if err != nil {
		var exit *exec.ExitError
		noMatch := strings.TrimSpace(string(stderr)) == "dpkg-query: no path found matching pattern "+path
		if errors.Is(err, exec.ErrNotFound) || errors.As(err, &exit) && exit.ExitCode() == 1 && len(data) == 0 && noMatch {
			return "", false, nil
		}
		return "", false, err
	}
	name, ok := parsePackageOwner(string(data), path)
	if !ok {
		return "", false, fmt.Errorf("unrecognized package ownership response")
	}
	return name, true, nil
}

func parsePackageOwner(text, path string) (string, bool) {
	var owners []string
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		name, reported, ok := strings.Cut(line, ": ")
		if !ok || name == "" || filepath.Clean(reported) != filepath.Clean(path) {
			return "", false
		}
		for _, c := range name {
			if c < 32 || c > 126 {
				return "", false
			}
		}
		owners = append(owners, name)
	}
	return strings.Join(owners, ", "), len(owners) > 0
}

func probableInstallSource(path string, pkgManaged bool, pkgName string) string {
	if pkgManaged {
		return "package manager (" + pkgName + ")"
	}
	switch {
	case strings.Contains(path, string(filepath.Separator)+".local"+string(filepath.Separator)+"bin"+string(filepath.Separator)):
		return "user-local binary"
	case strings.Contains(path, string(filepath.Separator)+"go"+string(filepath.Separator)+"bin"+string(filepath.Separator)):
		return "go install"
	case strings.HasPrefix(path, "/usr/local/bin/"):
		return "manual system-wide install"
	case strings.HasPrefix(path, "/usr/bin/"):
		return "system binary"
	case strings.Contains(path, string(filepath.Separator)+"bin"+string(filepath.Separator)):
		return "user/system PATH binary"
	default:
		return "unknown"
	}
}

func displayPath(path string) string {
	if home, err := os.UserHomeDir(); err == nil {
		if path == home {
			return "~"
		}
		prefix := home + string(filepath.Separator)
		if strings.HasPrefix(path, prefix) {
			return "~/" + strings.TrimPrefix(path, prefix)
		}
	}
	return path
}

func hasPATHShadowing(installs []gomapInstallation) bool {
	count := 0
	for _, inst := range installs {
		if inst.InPath {
			count++
		}
	}
	return count > 1
}

func hasAdditionalCopies(installs []gomapInstallation) bool {
	if len(installs) <= 1 {
		return false
	}
	if hasPATHShadowing(installs) {
		return false
	}
	return true
}

func padDoctorLabel(label string) string {
	if len(label) >= 9 {
		return label
	}
	return label + strings.Repeat(" ", 9-len(label))
}

func fallbackDoctorValue(value string) string {
	if strings.TrimSpace(value) == "" {
		return output.Warning("unknown")
	}
	return output.Info(value)
}

func tryRemoveFromPath(path string) bool {
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return false
	}

	if err := os.Remove(path); err == nil {
		return true
	}

	if os.Geteuid() == 0 {
		return false
	}

	fmt.Println(output.Info("🔐 Requesting sudo to remove system-wide installation..."))

	cmd := exec.Command("sudo", "rm", "-f", "--", path)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err == nil {
		return true
	}

	cmd = exec.Command("sudo", "-n", "rm", "-f", "--", path)
	return cmd.Run() == nil
}
