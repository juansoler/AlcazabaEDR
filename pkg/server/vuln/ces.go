package vuln

import (
	"fmt"
	"math"
	"strings"
)

// ComputeCES calculates a deterministic Contextual Exposure Score (0..100)
// that distinguishes between an unexposed dormant vulnerability and an
// actively exploited, internet-reachable, privileged service.
func ComputeCES(adv Advisory, ctx ExposureContext) CESBreakdown {
	factors := make(map[string]float64)
	rationale := make([]string, 0, 8)

	// 1. Base intelligence score (0..55)
	cvss := clamp(adv.CVSSScore, 0, 10)
	cvssPts := (cvss / 10.0) * 20.0
	factors["cvss"] = round2(cvssPts)

	epss := clamp(adv.EPSSScore, 0, 1)
	epssPts := epss * 20.0
	factors["epss"] = round2(epssPts)
	if epss >= 0.5 {
		rationale = append(rationale, fmt.Sprintf("EPSS elevado (%.1f%% probabilidad de explotación en 30d)", epss*100))
	}

	kevPts := 0.0
	if adv.IsKEV {
		kevPts += 12.0
		rationale = append(rationale, "Incluida en catálogo CISA KEV (explotación conocida activa)")
	}
	if adv.RansomwareLinked {
		kevPts += 6.0
		rationale = append(rationale, "Asociada a campañas conocidas de ransomware")
	}
	if adv.ExploitPublic {
		kevPts += 5.0
		rationale = append(rationale, "Existe evidencia pública de explotación")
	}
	if adv.ActiveCampaign {
		kevPts += 6.0
		rationale = append(rationale, "Actividad compatible con campaña activa observada")
	}
	factors["threat_intel"] = round2(kevPts)
	baseIntel := math.Min(60.0, cvssPts+epssPts+kevPts)

	// 2. Runtime & exposure multiplier (0.35..1.85)
	mult := 0.40
	if ctx.IsRunning {
		mult += 0.35
		factors["running_service"] = 0.35
		rationale = append(rationale, fmt.Sprintf("Componente %s actualmente en ejecución", ctx.PackageName))
	} else {
		rationale = append(rationale, fmt.Sprintf("Componente %s instalado pero sin proceso activo detectado", ctx.PackageName))
	}
	if ctx.IsInternetExposed {
		mult += 0.45
		factors["internet_exposed"] = 0.45
		rationale = append(rationale, fmt.Sprintf("Servicio expuesto externamente (puerto %d)", ctx.ExposedPort))
	} else if ctx.ExposedPort > 0 {
		mult += 0.15
		factors["internal_port"] = 0.15
	}
	switch strings.ToLower(strings.TrimSpace(ctx.PrivilegeLevel)) {
	case "root", "system":
		mult += 0.25
		factors["privilege_elevated"] = 0.25
		rationale = append(rationale, "Proceso con privilegios elevados (root/SYSTEM)")
	case "admin":
		mult += 0.15
		factors["privilege_admin"] = 0.15
	}
	if ctx.HasSecrets {
		mult += 0.15
		factors["secrets_present"] = 0.15
		rationale = append(rationale, "El servicio accede a credenciales o secretos detectados")
	}
	if ctx.LateralPathOpen {
		mult += 0.15
		factors["lateral_path"] = 0.15
		rationale = append(rationale, "Abre ruta potencial de movimiento lateral hacia activos críticos")
	}
	crit := clamp(ctx.AssetCriticality, 0, 1)
	if crit == 0 {
		crit = 0.5
	}
	mult += (crit - 0.5) * 0.30
	factors["asset_criticality"] = round2(crit)
	mult = clamp(mult, 0.35, 1.85)

	// 3. Compensating control reduction (0..0.60)
	reduction := 0.0
	switch strings.ToLower(strings.TrimSpace(ctx.CompensatingControl)) {
	case "vpatch_block":
		reduction = 0.45
		rationale = append(rationale, "Mitigación parcial activa: Virtual Patch en modo bloqueo")
	case "firewall_restricted":
		reduction = 0.35
		rationale = append(rationale, "Superficie restringida por regla de firewall contextual")
	case "detect_only":
		reduction = 0.10
		rationale = append(rationale, "Control en modo detección (sin bloqueo preventivo)")
	}
	factors["control_reduction"] = round2(reduction)

	raw := baseIntel * mult * (1.0 - reduction)
	score := round2(clamp(raw, 0, 100))

	sev := "low"
	rec := "Programar actualización en ciclo regular de mantenimiento"
	humanReview := false
	switch {
	case score >= 80:
		sev = "critical"
		rec = "Parchear o aplicar Virtual Patch/restricción de red de inmediato (requiere aprobación para acciones de impacto)"
		humanReview = true
	case score >= 60:
		sev = "high"
		rec = "Priorizar remediación en <48h y verificar exposición del puerto y privilegios"
		humanReview = ctx.IsInternetExposed
	case score >= 35:
		sev = "medium"
		rec = "Planificar remediación y mantener monitorización reforzada"
	}
	if ctx.FixedVersion != "" {
		rec = fmt.Sprintf("%s (versión corregida: %s)", rec, ctx.FixedVersion)
	}

	return CESBreakdown{
		Score:               score,
		Severity:            sev,
		BaseIntelScore:      round2(baseIntel),
		ExposureMultiplier:  round2(mult),
		ControlReduction:    round2(reduction),
		Factors:             factors,
		Rationale:           rationale,
		RecommendedAction:   rec,
		RequiresHumanReview: humanReview,
	}
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
