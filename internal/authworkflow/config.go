// Package authworkflow provides a strict declarative bridge to the existing
// approved authenticated assessment engine. It does not execute arbitrary steps.
package authworkflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/YOUR_USERNAME/php-assessment/internal/authdiscovery"
	"github.com/YOUR_USERNAME/php-assessment/internal/operations"
)

type Config struct {
	ID                    string   `json:"id"`
	Kind                  string   `json:"kind"`
	Target                string   `json:"target"`
	Authentication        Auth     `json:"authentication"`
	Security              Security `json:"security"`
	SQL                   SQL      `json:"sql"`
	VerificationOperation string   `json:"verification_operation"`
}
type Auth struct {
	LoginURL    string `json:"login_url"`
	VerifyURL   string `json:"verify_url"`
	UsernameEnv string `json:"username_env"`
	PasswordEnv string `json:"password_env"`
}
type Security struct {
	Level     string `json:"level"`
	VerifyURL string `json:"verify_url"`
}
type SQL struct {
	Endpoint      string `json:"endpoint"`
	Parameter     string `json:"parameter"`
	ReferenceID   string `json:"reference_id"`
	MissingID     string `json:"missing_id"`
	SemanticRules string `json:"semantic_rules"`
	Strategies    string `json:"strategies"`
}

type Outcome struct {
	WorkflowID            string                            `json:"workflow_id"`
	Target                string                            `json:"target"`
	Endpoint              string                            `json:"endpoint"`
	Parameter             string                            `json:"parameter"`
	Authentication        string                            `json:"authentication"`
	Security              *authdiscovery.SecurityAssessment `json:"security_assessment,omitempty"`
	Assessment            *authdiscovery.SQLAssessment      `json:"sql_assessment,omitempty"`
	Classification        string                            `json:"classification"`
	VerificationOperation string                            `json:"verification_operation"`
	RequestCount          int                               `json:"http_requests"`
	Note                  string                            `json:"note"`
}

func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if len(b) > 16*1024 {
		return c, errors.New("authenticated workflow exceeds 16 KiB")
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, fmt.Errorf("authenticated workflow JSON: %w", err)
	}
	var trailing any
	if err = d.Decode(&trailing); err != nil {
		if !errors.Is(err, io.EOF) {
			return c, fmt.Errorf("invalid trailing JSON: %w", err)
		}
	} else {
		return c, errors.New("extra JSON value")
	}
	if err = c.Validate(); err != nil {
		return c, err
	}
	// The configuration paths are resolved relative to its directory.
	if !filepath.IsAbs(c.SQL.SemanticRules) {
		c.SQL.SemanticRules = filepath.Join(filepath.Dir(path), c.SQL.SemanticRules)
	}
	if !filepath.IsAbs(c.SQL.Strategies) {
		c.SQL.Strategies = filepath.Join(filepath.Dir(path), c.SQL.Strategies)
	}
	if _, err = authdiscovery.LoadSemanticRules(c.SQL.SemanticRules); err != nil {
		return c, fmt.Errorf("semantic rules: %w", err)
	}
	if _, err = authdiscovery.LoadSQLStrategies(c.SQL.Strategies); err != nil {
		return c, fmt.Errorf("strategy rules: %w", err)
	}
	return c, nil
}
func (c Config) Validate() error {
	if !regexp.MustCompile(`^[a-z][a-z0-9-]{2,63}$`).MatchString(c.ID) {
		return errors.New("invalid authenticated workflow ID")
	}
	if c.Kind != "observation" {
		return errors.New("authenticated bridge workflows must be kind observation")
	}
	if c.VerificationOperation != "verify.sql_semantic_controls" {
		return errors.New("only registered semantic SQL observation operation is allowed")
	}
	if _, ok := operations.DefaultRegistry()[c.VerificationOperation]; !ok {
		return errors.New("verification operation not registered")
	}
	if c.Security.Level != "low" || c.Security.VerifyURL == "" {
		return errors.New("explicit Low security verification required")
	}
	if c.Target == "" || c.Authentication.LoginURL == "" || c.Authentication.VerifyURL == "" || c.SQL.Endpoint == "" || c.SQL.Parameter == "" || c.SQL.SemanticRules == "" || c.SQL.Strategies == "" {
		return errors.New("target, auth, SQL binding and rule files are required")
	}
	if c.SQL.ReferenceID == "" || c.SQL.MissingID == "" {
		return errors.New("known and absent controls are required")
	}
	if c.Authentication.UsernameEnv == "" || c.Authentication.PasswordEnv == "" || c.Authentication.UsernameEnv == c.Authentication.PasswordEnv {
		return errors.New("distinct credential environment variable names required")
	}
	if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`).MatchString(c.Authentication.UsernameEnv) || !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`).MatchString(c.Authentication.PasswordEnv) {
		return errors.New("invalid credential variable name")
	}
	return nil
}
func Run(ctx context.Context, c Config, authorize, active bool, maxPages int, timeout time.Duration) (Outcome, error) {
	o := Outcome{WorkflowID: c.ID, Target: c.Target, Endpoint: c.SQL.Endpoint, Parameter: c.SQL.Parameter, VerificationOperation: c.VerificationOperation, Classification: "not_assessed", Note: "Declarative bridge through prevalidated authenticated assessment engine; no independent claim of SQL injection exploitability."}
	if !authorize || !active {
		return o, errors.New("authenticated workflow requires both -authorize-lab and -active")
	}
	if err := c.Validate(); err != nil {
		return o, err
	}
	rules, err := authdiscovery.LoadSemanticRules(c.SQL.SemanticRules)
	if err != nil {
		return o, err
	}
	strategies, err := authdiscovery.LoadSQLStrategies(c.SQL.Strategies)
	if err != nil {
		return o, err
	}
	result, err := authdiscovery.Run(ctx, authdiscovery.Options{Target: c.Target, LoginURL: c.Authentication.LoginURL, VerifyURL: c.Authentication.VerifyURL, UsernameEnv: c.Authentication.UsernameEnv, PasswordEnv: c.Authentication.PasswordEnv, Authorized: true, SecurityLevel: c.Security.Level, SecurityVerifyURL: c.Security.VerifyURL, MaxPages: maxPages, Timeout: timeout, SQLCheck: &authdiscovery.SQLCheckOptions{Endpoint: c.SQL.Endpoint, Parameter: c.SQL.Parameter, ReferenceID: c.SQL.ReferenceID, MissingID: c.SQL.MissingID, RecordPattern: rules.RecordPattern, Strategies: strategies.Strategies, Approved: true}})
	if err != nil {
		return o, err
	}
	o.Authentication = result.AuthStatus
	o.Security = result.SecurityAssessment
	o.Assessment = result.SQLAssessment
	o.RequestCount = result.Requests
	if result.SQLAssessment != nil {
		o.Classification = result.SQLAssessment.Outcome
	}
	return o, nil
}
