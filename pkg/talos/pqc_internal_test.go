// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package talos //nolint:testpackage

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/siderolabs/talos/pkg/machinery/config/generate/secrets"
	"github.com/siderolabs/talos/pkg/machinery/gendata"
)

// TestSecretsBundleToMachineSecretsPQC checks that a bundle with a post-quantum (ML-DSA)
// Talos API CA, as made by `talosctl rotate-ca --with-pqc`, converts to machine secrets.
func TestSecretsBundleToMachineSecretsPQC(t *testing.T) {
	t.Parallel()

	versionContract, err := validateVersionContract(gendata.VersionTag)
	if err != nil {
		t.Fatal(err)
	}

	bundle, err := secrets.NewBundle(secrets.NewFixedClock(time.Now()), versionContract, secrets.WithPQC(secrets.PKITalos))
	if err != nil {
		t.Fatal(err)
	}

	state, err := secretsBundleTomachineSecrets(bundle)
	if err != nil {
		t.Fatalf("convert PQC secrets bundle: %s", err)
	}

	if state.ClientConfiguration.Cert.ValueString() == "" {
		t.Fatal("no client certificate")
	}

	notBefore := time.Now().Truncate(time.Second)
	notAfter := notBefore.Add(time.Hour)

	cc, err := generateClientConfiguration(bundle, "test", notBefore, notAfter)
	if err != nil {
		t.Fatalf("generate client configuration: %s", err)
	}

	again, err := generateClientConfiguration(bundle, "test", notBefore, notAfter)
	if err != nil {
		t.Fatal(err)
	}

	if cc != again {
		t.Fatal("client configuration is not deterministic")
	}

	caPEM, err := base64.StdEncoding.DecodeString(cc.CA.ValueString())
	if err != nil {
		t.Fatal(err)
	}

	certPEM, err := base64.StdEncoding.DecodeString(cc.Cert.ValueString())
	if err != nil {
		t.Fatal(err)
	}

	caBlock, _ := pem.Decode(caPEM)
	certBlock, _ := pem.Decode(certPEM)

	if caBlock == nil || certBlock == nil {
		t.Fatal("cannot decode PEM")
	}

	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	if cert.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("unexpected signature algorithm %s", cert.SignatureAlgorithm)
	}

	if err = cert.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("client certificate is not signed by the CA: %s", err)
	}
}

func TestPostQuantumBundleOptions(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		postQuantum types.Bool
		expected    int
	}{
		{name: "unset", postQuantum: types.BoolNull(), expected: 0},
		{name: "unknown", postQuantum: types.BoolUnknown(), expected: 0},
		{name: "false", postQuantum: types.BoolValue(false), expected: 0},
		{name: "true", postQuantum: types.BoolValue(true), expected: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := len(postQuantumBundleOptions(tc.postQuantum)); got != tc.expected {
				t.Fatalf("expected %d options, got %d", tc.expected, got)
			}
		})
	}
}

func TestValidatePostQuantumTalosVersion(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		postQuantum  types.Bool
		talosVersion types.String
		expectError  bool
	}{
		{name: "true, v1.14", postQuantum: types.BoolValue(true), talosVersion: types.StringValue("v1.14"), expectError: true},
		{name: "true, 1.14.2", postQuantum: types.BoolValue(true), talosVersion: types.StringValue("1.14.2"), expectError: true},
		{name: "true, v1.15", postQuantum: types.BoolValue(true), talosVersion: types.StringValue("v1.15")},
		{name: "true, 1.15.1", postQuantum: types.BoolValue(true), talosVersion: types.StringValue("1.15.1")},
		{name: "true, v1.16", postQuantum: types.BoolValue(true), talosVersion: types.StringValue("v1.16")},
		{name: "true, default version", postQuantum: types.BoolValue(true), talosVersion: types.StringNull()},
		{name: "true, unknown version", postQuantum: types.BoolValue(true), talosVersion: types.StringUnknown()},
		{name: "true, invalid version", postQuantum: types.BoolValue(true), talosVersion: types.StringValue("invalid")},
		{name: "false, v1.14", postQuantum: types.BoolValue(false), talosVersion: types.StringValue("v1.14")},
		{name: "unset, v1.14", postQuantum: types.BoolNull(), talosVersion: types.StringValue("v1.14")},
		{name: "unknown, v1.14", postQuantum: types.BoolUnknown(), talosVersion: types.StringValue("v1.14")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			diags := validatePostQuantumTalosVersion(tc.postQuantum, tc.talosVersion)
			if diags.HasError() != tc.expectError {
				t.Fatalf("expected error %t, got %v", tc.expectError, diags)
			}
		})
	}
}

func TestPostQuantumPlanModifier(t *testing.T) {
	t.Parallel()

	objectType := tftypes.Object{AttributeTypes: map[string]tftypes.Type{}}
	nullObject := tftypes.NewValue(objectType, nil)
	object := tftypes.NewValue(objectType, map[string]tftypes.Value{})

	for _, tc := range []struct {
		name            string
		stateRaw        tftypes.Value
		planRaw         tftypes.Value
		config          types.Bool
		state           types.Bool
		plan            types.Bool
		expectedPlan    types.Bool
		expectedReplace bool
	}{
		{
			name:         "create, unset",
			stateRaw:     nullObject,
			planRaw:      object,
			config:       types.BoolNull(),
			state:        types.BoolNull(),
			plan:         types.BoolUnknown(),
			expectedPlan: types.BoolUnknown(),
		},
		{
			name:         "create, true",
			stateRaw:     nullObject,
			planRaw:      object,
			config:       types.BoolValue(true),
			state:        types.BoolNull(),
			plan:         types.BoolValue(true),
			expectedPlan: types.BoolValue(true),
		},
		{
			name:         "create, unknown",
			stateRaw:     nullObject,
			planRaw:      object,
			config:       types.BoolUnknown(),
			state:        types.BoolNull(),
			plan:         types.BoolUnknown(),
			expectedPlan: types.BoolUnknown(),
		},
		{
			name:         "existing, unset keeps the state",
			stateRaw:     object,
			planRaw:      object,
			config:       types.BoolNull(),
			state:        types.BoolValue(true),
			plan:         types.BoolUnknown(),
			expectedPlan: types.BoolValue(true),
		},
		{
			name:         "existing, unset keeps the state (false)",
			stateRaw:     object,
			planRaw:      object,
			config:       types.BoolNull(),
			state:        types.BoolValue(false),
			plan:         types.BoolValue(false),
			expectedPlan: types.BoolValue(false),
		},
		{
			name:            "existing, unknown stays unknown",
			stateRaw:        object,
			planRaw:         object,
			config:          types.BoolUnknown(),
			state:           types.BoolValue(false),
			plan:            types.BoolUnknown(),
			expectedPlan:    types.BoolUnknown(),
			expectedReplace: true,
		},
		{
			name:         "existing, unchanged",
			stateRaw:     object,
			planRaw:      object,
			config:       types.BoolValue(true),
			state:        types.BoolValue(true),
			plan:         types.BoolValue(true),
			expectedPlan: types.BoolValue(true),
		},
		{
			name:            "existing, changed",
			stateRaw:        object,
			planRaw:         object,
			config:          types.BoolValue(false),
			state:           types.BoolValue(true),
			plan:            types.BoolValue(false),
			expectedPlan:    types.BoolValue(false),
			expectedReplace: true,
		},
		{
			name:         "existing legacy state, false",
			stateRaw:     object,
			planRaw:      object,
			config:       types.BoolValue(false),
			state:        types.BoolNull(),
			plan:         types.BoolValue(false),
			expectedPlan: types.BoolValue(false),
		},
		{
			name:            "existing legacy state, true",
			stateRaw:        object,
			planRaw:         object,
			config:          types.BoolValue(true),
			state:           types.BoolNull(),
			plan:            types.BoolValue(true),
			expectedPlan:    types.BoolValue(true),
			expectedReplace: true,
		},
		{
			name:         "destroy",
			stateRaw:     object,
			planRaw:      nullObject,
			config:       types.BoolNull(),
			state:        types.BoolValue(true),
			plan:         types.BoolNull(),
			expectedPlan: types.BoolNull(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := planmodifier.BoolRequest{
				State:       tfsdk.State{Raw: tc.stateRaw},
				Plan:        tfsdk.Plan{Raw: tc.planRaw},
				ConfigValue: tc.config,
				StateValue:  tc.state,
				PlanValue:   tc.plan,
			}
			resp := &planmodifier.BoolResponse{PlanValue: tc.plan}

			postQuantumPlanModifier().PlanModifyBool(context.Background(), req, resp)

			if !resp.PlanValue.Equal(tc.expectedPlan) {
				t.Errorf("expected plan %s, got %s", tc.expectedPlan, resp.PlanValue)
			}

			if resp.RequiresReplace != tc.expectedReplace {
				t.Errorf("expected requires replace %t, got %t", tc.expectedReplace, resp.RequiresReplace)
			}
		})
	}
}

func TestPostQuantumFromOSCert(t *testing.T) {
	t.Parallel()

	versionContract, err := validateVersionContract(gendata.VersionTag)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		opts     []secrets.Option
		expected bool
	}{
		{name: "classic", expected: false},
		{name: "post-quantum", opts: []secrets.Option{secrets.WithPQC(secrets.PKITalos)}, expected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			bundle, err := secrets.NewBundle(secrets.NewFixedClock(time.Now()), versionContract, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}

			state, err := secretsBundleTomachineSecrets(bundle)
			if err != nil {
				t.Fatal(err)
			}

			if state.PostQuantum.ValueBool() != tc.expected {
				t.Fatalf("expected machine secrets post_quantum %t, got %s", tc.expected, state.PostQuantum)
			}

			got, err := postQuantumFromOSCert(state.MachineSecrets.Certs.OS.Cert.ValueString())
			if err != nil {
				t.Fatal(err)
			}

			if !got.Equal(types.BoolValue(tc.expected)) {
				t.Fatalf("expected %t, got %s", tc.expected, got)
			}
		})
	}

	if _, err := postQuantumFromOSCert("not base64!"); err == nil {
		t.Fatal("expected an error for an invalid certificate")
	}
}
