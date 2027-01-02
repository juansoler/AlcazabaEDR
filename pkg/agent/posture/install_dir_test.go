package posture

import "testing"

func TestInferInstallDirAndCollectors(t *testing.T) {
	if got := InferInstallDir(`C:\totalcmd\`, "", ""); got != `C:\totalcmd` {
		t.Fatalf("expected C:\\totalcmd, got %q", got)
	}
	if got := InferInstallDir("", `"C:\Users\Admin\AppData\Local\Programs\cursor\Cursor.exe",0`, ""); got != `C:\Users\Admin\AppData\Local\Programs\cursor` {
		t.Fatalf("expected cursor dir from DisplayIcon, got %q", got)
	}
	if got := InferInstallDir("", "", `MsiExec.exe /X{12345678-1234-1234-1234-123456789012}`); got != "" {
		t.Fatalf("expected empty dir for msiexec uninstall string, got %q", got)
	}
	if got := InferInstallDir(`C:\Users\Admin\Downloads\badapp`, "", ""); got != "" {
		t.Fatalf("expected Downloads dir rejected, got %q", got)
	}

	pkgs := []PackageInfo{
		{Name: "Total Commander", Publisher: "Ghisler Software GmbH", InstallLocation: `C:\totalcmd`},
		{Name: "Go", Publisher: "https://go.dev", InstallLocation: `C:\Program Files\Go`},
		{Name: "Bad", Publisher: "Sectigo Public Code Signing CA E36"},
		{Name: "Empty", Publisher: "-"},
	}
	dirs := CollectInventoryInstallDirs(pkgs)
	if len(dirs) != 2 {
		t.Fatalf("expected 2 dirs, got %v", dirs)
	}
	pubs := CollectInventoryPublishers(pkgs)
	if len(pubs) != 1 || pubs[0] != "Ghisler Software GmbH" {
		t.Fatalf("expected only valid non-CA publisher, got %v", pubs)
	}
}
