package main

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
	"sentinel/pkg/server/fleet"
)

func TestAppControlAPI_EndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1")

	srv := NewAppControlServer(t.TempDir(), nil, nil, nil)
	srv.SetupRoutes(api)

	// Update policy to block_untrusted
	req := httptest.NewRequest(http.MethodPut, "/api/v1/appcontrol/policy", bytes.NewBufferString(`{"mode":"block_untrusted","block_installers":true,"block_portable_user_paths":true,"block_removable_drives":true,"allow_signed_trusted_publishers":true,"notify_user":true}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT policy expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Simulate blocked event from endpoint
	srv.HandleAgentEvent(context.Background(), nil, common.AppControlEventPayload{
		EventID:     "evt-1",
		HostID:      "WKSTN-01",
		Action:      "blocked",
		Category:    "portable",
		ProcessName: "portable.exe",
		SHA256:      "abc123",
	})

	// Approve hash via 1-click endpoint
	reqApr := httptest.NewRequest(http.MethodPost, "/api/v1/appcontrol/approve", bytes.NewBufferString(`{"kind":"sha256","value":"abc123"}`))
	reqApr.Header.Set("Content-Type", "application/json")
	wApr := httptest.NewRecorder()
	r.ServeHTTP(wApr, reqApr)
	if wApr.Code != http.StatusOK {
		t.Fatalf("POST approve expected 200, got %d: %s", wApr.Code, wApr.Body.String())
	}

	// Verify events list
	wEvt := httptest.NewRecorder()
	r.ServeHTTP(wEvt, httptest.NewRequest(http.MethodGet, "/api/v1/appcontrol/events", nil))
	if wEvt.Code != http.StatusOK || !bytes.Contains(wEvt.Body.Bytes(), []byte("portable.exe")) {
		t.Fatalf("GET events unexpected response: %d %s", wEvt.Code, wEvt.Body.String())
	}

	// Export 24h audit JSON
	wExp := httptest.NewRecorder()
	r.ServeHTTP(wExp, httptest.NewRequest(http.MethodGet, "/api/v1/appcontrol/audit/export?hours=24&download=true", nil))
	if wExp.Code != http.StatusOK || !bytes.Contains(wExp.Body.Bytes(), []byte("suggested_allowed_hashes")) {
		t.Fatalf("GET audit/export unexpected response: %d %s", wExp.Code, wExp.Body.String())
	}

	// Learn from exported JSON
	reqLearn := httptest.NewRequest(http.MethodPost, "/api/v1/appcontrol/audit/learn", bytes.NewBufferString(`{"hours":24,"approve_hashes":true,"approve_publishers":true}`))
	reqLearn.Header.Set("Content-Type", "application/json")
	wLearn := httptest.NewRecorder()
	r.ServeHTTP(wLearn, reqLearn)
	if wLearn.Code != http.StatusOK {
		t.Fatalf("POST audit/learn expected 200, got %d: %s", wLearn.Code, wLearn.Body.String())
	}

	// Simulate hash_updated event from endpoint -> auto-updates global policy
	srv.HandleAgentEvent(context.Background(), nil, common.AppControlEventPayload{
		EventID: "evt-upd", HostID: "WKSTN-01", Action: "hash_updated", Category: "baseline_update",
		ProcessName: "portable.exe", FilePath: `C:\Apps\portable.exe`, OldSHA256: "abc123", SHA256: "def456",
	})
	wPol := httptest.NewRecorder()
	r.ServeHTTP(wPol, httptest.NewRequest(http.MethodGet, "/api/v1/appcontrol/policy", nil))
	if !bytes.Contains(wPol.Body.Bytes(), []byte("def456")) {
		t.Fatalf("expected hash_updated to replace abc123 with def456, got %s", wPol.Body.String())
	}
}

func TestFleetUploadAndDeploy_PreauthorizesAppControl(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1")
	api.Use(func(c *gin.Context) {
		c.Set("auth_role", RoleAdmin)
		c.Next()
	})

	fleetMgr := fleet.NewManager(t.TempDir())
	acSrv := NewAppControlServer(t.TempDir(), nil, nil, nil)
	fleetSrv := NewFleetServer(fleetMgr, nil, nil, nil, "test-key")
	fleetSrv.SetAppControl(acSrv)

	// Pre-existing catalog package saved before SetAppControl / restart.
	existingPkg, err := fleetMgr.SaveUploadedInstaller(fleet.SoftwarePackage{
		Name: "mesh-existing",
		OS:   "windows",
	}, "mesh-existing.msi", bytes.NewBufferString("existing-msi-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if added := fleetSrv.PreauthorizeExistingCatalog(); added != 1 {
		t.Fatalf("expected 1 existing catalog package pre-authorized, got %d", added)
	}
	foundExisting := false
	for _, h := range acSrv.mgr.GetPolicy().AllowedHashes {
		if h == existingPkg.SHA256 {
			foundExisting = true
		}
	}
	if !foundExisting {
		t.Fatalf("expected existing package SHA256 %s in AllowedHashes", existingPkg.SHA256)
	}

	acSrv.SetupRoutes(api)
	fleetSrv.SetupRoutes(api)

	// Upload a new custom installer via multipart POST.
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "mcc-gui-windows-amd64-v1.16.0.msi")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("fake-msi-installer-content")); err != nil {
		t.Fatal(err)
	}
	_ = writer.WriteField("name", "mesh")
	_ = writer.WriteField("os", "windows")
	_ = writer.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/packages/upload", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("upload expected 201, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Package                 fleet.SoftwarePackage `json:"package"`
		AppControlPreauthorized bool                  `json:"appcontrol_preauthorized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.AppControlPreauthorized {
		t.Fatalf("expected appcontrol_preauthorized=true, got %s", w.Body.String())
	}
	foundUploaded := false
	for _, h := range acSrv.mgr.GetPolicy().AllowedHashes {
		if h == resp.Package.SHA256 {
			foundUploaded = true
		}
	}
	if !foundUploaded {
		t.Fatalf("expected uploaded SHA256 %s in AllowedHashes", resp.Package.SHA256)
	}

	// Simulate managed_deploy hash_updated event from endpoint after install finishes.
	acSrv.HandleAgentEvent(context.Background(), nil, common.AppControlEventPayload{
		EventID:     "evt-deploy-1",
		HostID:      "WS-1",
		Action:      "hash_updated",
		Category:    "managed_deploy",
		ProcessName: "MeshCentralClient.exe",
		FilePath:    `C:\Program Files\MeshCentral Client\MeshCentralClient.exe`,
		SHA256:      "installed_app_sha_001",
		SignedValid: true,
		Signer:      "MeshCentral",
	})
	pol := acSrv.mgr.GetPolicy()
	if len(pol.BaselineEntries) != 1 || pol.BaselineEntries[0].SHA256 != "installed_app_sha_001" || pol.BaselineEntries[0].Source != "managed_deploy" {
		t.Fatalf("expected managed_deploy BaselineEntry recorded, got %+v", pol.BaselineEntries)
	}
}

func TestAppControlAPI_BlockAppAndProtectCore(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	api := r.Group("/api/v1")

	srv := NewAppControlServer(t.TempDir(), nil, nil, nil)
	srv.SetupRoutes(api)

	// Reject blocking sentinel-agent.exe
	reqProt := httptest.NewRequest(http.MethodPost, "/api/v1/appcontrol/block-app", bytes.NewBufferString(`{"process_name":"sentinel-agent.exe"}`))
	reqProt.Header.Set("Content-Type", "application/json")
	wProt := httptest.NewRecorder()
	r.ServeHTTP(wProt, reqProt)
	if wProt.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 blocking sentinel-agent.exe, got %d: %s", wProt.Code, wProt.Body.String())
	}

	// Block running process/app by name + hash
	reqBlk := httptest.NewRequest(http.MethodPost, "/api/v1/appcontrol/block-app", bytes.NewBufferString(`{"app_name":"Steam","process_name":"steam.exe","sha256":"deadbeef1234"}`))
	reqBlk.Header.Set("Content-Type", "application/json")
	wBlk := httptest.NewRecorder()
	r.ServeHTTP(wBlk, reqBlk)
	if wBlk.Code != http.StatusOK {
		t.Fatalf("expected 200 blocking steam.exe, got %d: %s", wBlk.Code, wBlk.Body.String())
	}
	pol := srv.mgr.GetPolicy()
	if len(pol.BlockedNames) != 1 || pol.BlockedNames[0] != "steam.exe" || len(pol.BlockedHashes) != 1 || pol.BlockedHashes[0] != "deadbeef1234" {
		t.Fatalf("unexpected policy after block-app: %+v", pol)
	}
}
