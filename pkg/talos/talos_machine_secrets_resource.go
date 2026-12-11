// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package talos

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/siderolabs/talos/pkg/machinery/config/generate/secrets"
	"github.com/siderolabs/talos/pkg/machinery/gendata"
	"go.yaml.in/yaml/v4"
	"golang.org/x/mod/semver"
)

var (
	_ resource.Resource                   = &talosMachineSecretsResource{}
	_ resource.ResourceWithUpgradeState   = &talosMachineSecretsResource{}
	_ resource.ResourceWithImportState    = &talosMachineSecretsResource{}
	_ resource.ResourceWithModifyPlan     = &talosMachineSecretsResource{}
	_ resource.ResourceWithValidateConfig = &talosMachineSecretsResource{}
)

// OverridableTimeFunc is a function that returns the current time. It is used to allow tests to override the current time.
//
//nolint:gocritic
var OverridableTimeFunc = func() time.Time {
	return time.Now()
}

type talosMachineSecretsResource struct{}

type talosMachineSecretsResourceModelV0 struct {
	ID             types.String `tfsdk:"id"`
	TalosVersion   types.String `tfsdk:"talos_version"`
	MachineSecrets types.String `tfsdk:"machine_secrets"`
}

type talosMachineSecretsResourceModelV1 struct {
	ID                  types.String        `tfsdk:"id"`
	TalosVersion        types.String        `tfsdk:"talos_version"`
	MachineSecrets      machineSecrets      `tfsdk:"machine_secrets"`
	ClientConfiguration clientConfiguration `tfsdk:"client_configuration"`
	PostQuantum         types.Bool          `tfsdk:"post_quantum"`
}

type clientConfiguration struct {
	CA   types.String `tfsdk:"ca_certificate"`
	Cert types.String `tfsdk:"client_certificate"`
	Key  types.String `tfsdk:"client_key"`
}

type machineSecrets struct {
	Cluster    machineSecretsCluster    `tfsdk:"cluster"`
	Secrets    machineSecretsSecrets    `tfsdk:"secrets"`
	TrustdInfo machineSecretsTrustdInfo `tfsdk:"trustdinfo"`
	Certs      machineSecretsCerts      `tfsdk:"certs"`
}

type machineSecretsCluster struct {
	ID     types.String `tfsdk:"id"`
	Secret types.String `tfsdk:"secret"`
}

type machineSecretsSecrets struct {
	BootstrapToken            types.String `tfsdk:"bootstrap_token"`
	SecretboxEncryptionSecret types.String `tfsdk:"secretbox_encryption_secret"`
	AESCBCEncryptionSecret    types.String `tfsdk:"aescbc_encryption_secret"`
}

type machineSecretsTrustdInfo struct {
	Token types.String `tfsdk:"token"`
}

type machineSecretsCerts struct {
	Etcd              machineSecretsCertKeyPair            `tfsdk:"etcd"`
	K8s               machineSecretsCertKeyPair            `tfsdk:"k8s"`
	K8sAggregator     machineSecretsCertKeyPair            `tfsdk:"k8s_aggregator"`
	K8sServiceAccount machineSecretsCertsK8sServiceAccount `tfsdk:"k8s_serviceaccount"`
	OS                machineSecretsCertKeyPair            `tfsdk:"os"`
}

type machineSecretsCertsK8sServiceAccount struct {
	Key types.String `tfsdk:"key"`
}

type machineSecretsCertKeyPair struct {
	Cert types.String `tfsdk:"cert"`
	Key  types.String `tfsdk:"key"`
}

// NewTalosMachineSecretsResource implements the resource.Resource interface.
func NewTalosMachineSecretsResource() resource.Resource {
	return &talosMachineSecretsResource{}
}

func (r *talosMachineSecretsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_machine_secrets"
}

func (r *talosMachineSecretsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Version:     1,
		Description: "Generate machine secrets for Talos cluster.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "The computed ID of the Talos cluster",
				Computed:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"talos_version": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "The Talos version contract used to generate the secrets. Example values: `v1.12`, `v1.12.1`, `1.12`, `1.12.1`",
				Validators: []validator.String{
					talosVersionValid(),
				},
				PlanModifiers: []planmodifier.String{
					talosMachineFeaturesVersionDefaults(),
				},
			},
			"post_quantum": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Description: postQuantumDescription,
				PlanModifiers: []planmodifier.Bool{
					postQuantumPlanModifier(),
				},
			},
			"machine_secrets": machineSecretsOutputSchemaAttribute(),
			"client_configuration": schema.SingleNestedAttribute{
				Attributes: map[string]schema.Attribute{
					"ca_certificate": schema.StringAttribute{
						Computed:    true,
						Description: "The client CA certificate",
					},
					"client_certificate": schema.StringAttribute{
						Computed:    true,
						Description: "The client certificate",
					},
					"client_key": schema.StringAttribute{
						Computed:    true,
						Sensitive:   true,
						Description: "The client key",
					},
				},
				Computed:    true,
				Description: "The generated client configuration data",
			},
		},
	}
}

func machineSecretsOutputSchemaAttribute() schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		Description: "The secrets for the talos cluster",
		Attributes: map[string]schema.Attribute{
			"cluster": schema.SingleNestedAttribute{
				Attributes: map[string]schema.Attribute{
					"id": schema.StringAttribute{
						Description: "The cluster ID",
						Computed:    true,
					},
					"secret": schema.StringAttribute{
						Description: "The cluster secret",
						Computed:    true,
						Sensitive:   true,
					},
				},
				Description: "The cluster secrets",
				Computed:    true,
			},
			"secrets": schema.SingleNestedAttribute{
				Attributes: map[string]schema.Attribute{
					"bootstrap_token": schema.StringAttribute{
						Description: "The bootstrap token",
						Computed:    true,
						Sensitive:   true,
					},
					"secretbox_encryption_secret": schema.StringAttribute{
						Description: "The secretbox encryption secret",
						Computed:    true,
						Sensitive:   true,
					},
					"aescbc_encryption_secret": schema.StringAttribute{
						Description: "The AES-CBC encryption secret",
						Computed:    true,
						Sensitive:   true,
					},
				},
				Description: "kubernetes cluster secrets",
				Computed:    true,
			},
			"trustdinfo": schema.SingleNestedAttribute{
				Attributes: map[string]schema.Attribute{
					"token": schema.StringAttribute{
						Description: "The trustd token",
						Computed:    true,
						Sensitive:   true,
					},
				},
				Description: "trustd secrets",
				Computed:    true,
			},
			"certs": schema.SingleNestedAttribute{
				Attributes: map[string]schema.Attribute{
					"etcd":           certSchema(),
					"k8s":            certSchema(),
					"k8s_aggregator": certSchema(),
					"k8s_serviceaccount": schema.SingleNestedAttribute{
						Attributes: map[string]schema.Attribute{
							"key": schema.StringAttribute{
								Description: "The service account key",
								Computed:    true,
								Sensitive:   true,
							},
						},
						Description: "The service account secrets",
						Computed:    true,
					},
					"os": certSchema(),
				},
				Computed: true,
			},
		},
		Computed: true,
	}
}

func certSchema() schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		Description: "The certificate and key pair",
		Attributes: map[string]schema.Attribute{
			"cert": schema.StringAttribute{
				Description: "certificate data",
				Computed:    true,
			},
			"key": schema.StringAttribute{
				Description: "key data",
				Computed:    true,
				Sensitive:   true,
			},
		},
		Computed: true,
	}
}

func (r *talosMachineSecretsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var obj types.Object

	diags := req.Plan.Get(ctx, &obj)
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	var plan talosMachineSecretsResourceModelV1

	diags = obj.As(ctx, &plan, basetypes.ObjectAsOptions{
		UnhandledNullAsEmpty:    true,
		UnhandledUnknownAsEmpty: true,
	})
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	versionContract, err := validateVersionContract(plan.TalosVersion.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(
			"failed to validate talos version",
			err.Error(),
		)

		return
	}

	secretsBundle, err := secrets.NewBundle(secrets.NewFixedClock(time.Now()), versionContract, postQuantumBundleOptions(plan.PostQuantum)...)
	if err != nil {
		resp.Diagnostics.AddError(
			"failed to generate secrets bundle",
			err.Error(),
		)

		return
	}

	state, err := secretsBundleTomachineSecrets(secretsBundle)
	if err != nil {
		resp.Diagnostics.AddError("failed to convert secrets bundle to machine secrets", err.Error())

		return
	}

	state.TalosVersion = plan.TalosVersion

	// state.PostQuantum is set from the generated Talos API CA: it matches the configured value,
	// or tells which CA Talos generated by default when post_quantum is unset

	// Set state to fully populated data
	diags = resp.State.Set(ctx, &state)
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}
}

func (r *talosMachineSecretsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var postQuantum types.Bool

	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("post_quantum"), &postQuantum)...)

	if resp.Diagnostics.HasError() || !postQuantum.IsNull() {
		return
	}

	// state written before post_quantum existed has it null: set it from the Talos API CA,
	// so that it holds the actual value, and an unset post_quantum shows no diff
	postQuantum, err := postQuantumFromState(ctx, req.State)
	if err != nil {
		tflog.Warn(ctx, "failed to determine post_quantum from the Talos API CA", map[string]any{"error": err.Error()})

		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("post_quantum"), postQuantum)...)
}

func (r *talosMachineSecretsResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var (
		postQuantum  types.Bool
		talosVersion types.String
	)

	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("post_quantum"), &postQuantum)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("talos_version"), &talosVersion)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(validatePostQuantumTalosVersion(postQuantum, talosVersion)...)
}

func (r *talosMachineSecretsResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// delete is a no-op
	if req.Plan.Raw.IsNull() {
		return
	}

	clientConfigurationPath := path.Root("client_configuration")

	var obj types.Object

	resp.Diagnostics.Append(req.State.GetAttribute(ctx, clientConfigurationPath, &obj)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var clientConfigurationData clientConfiguration

	diags := obj.As(ctx, &clientConfigurationData, basetypes.ObjectAsOptions{
		UnhandledNullAsEmpty:    true,
		UnhandledUnknownAsEmpty: true,
	})
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	if clientConfigurationData.CA.IsNull() || clientConfigurationData.CA.IsUnknown() {
		return
	}

	clientCertificate := clientConfigurationData.Cert.ValueString()

	clientCertificateBytes, err := base64ToBytes(clientCertificate)
	if err != nil {
		resp.Diagnostics.AddError("failed to decode client certificate", err.Error())

		return
	}

	block, _ := pem.Decode(clientCertificateBytes)
	if block == nil {
		resp.Diagnostics.AddError("failed to decode client certificate", "failed to parse PEM block")

		return
	}

	x509Cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		resp.Diagnostics.AddError("failed to parse client certificate", err.Error())

		return
	}

	// check if NotAfter expires in a month
	if x509Cert.NotAfter.Before(OverridableTimeFunc().AddDate(0, 1, 0)) {
		tflog.Info(ctx, "client certificate expires in a month, needs regeneration")

		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("client_configuration").AtName("ca_certificate"), types.StringUnknown())...)
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("client_configuration").AtName("client_certificate"), types.StringUnknown())...)
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("client_configuration").AtName("client_key"), types.StringUnknown())...)

		if resp.Diagnostics.HasError() {
			return
		}
	}
}

func (r *talosMachineSecretsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var talosVersion string

	diags := req.Plan.GetAttribute(ctx, path.Root("talos_version"), &talosVersion)
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Set state to fully populated data
	diags = resp.State.SetAttribute(ctx, path.Root("talos_version"), talosVersion)
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	var postQuantum types.Bool

	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("post_quantum"), &postQuantum)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// the plan has no value for state written before post_quantum existed (e.g. when refresh is skipped):
	// the secrets are not regenerated on update, so take it from the Talos API CA
	if postQuantum.IsNull() || postQuantum.IsUnknown() {
		var err error

		postQuantum, err = postQuantumFromState(ctx, req.State)
		if err != nil {
			resp.Diagnostics.AddError("failed to determine post_quantum from the Talos API CA", err.Error())

			return
		}
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("post_quantum"), postQuantum)...)

	if resp.Diagnostics.HasError() {
		return
	}

	clientConfigurationPath := path.Root("client_configuration")

	var obj types.Object

	resp.Diagnostics.Append(req.State.GetAttribute(ctx, clientConfigurationPath, &obj)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var clientConfigurationData clientConfiguration

	diags = obj.As(ctx, &clientConfigurationData, basetypes.ObjectAsOptions{
		UnhandledNullAsEmpty:    true,
		UnhandledUnknownAsEmpty: true,
	})
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}

	if clientConfigurationData.CA.IsNull() || clientConfigurationData.CA.IsUnknown() {
		return
	}

	clientCertificate := clientConfigurationData.Cert.ValueString()

	clientCertificateBytes, err := base64ToBytes(clientCertificate)
	if err != nil {
		resp.Diagnostics.AddError("failed to decode client certificate", err.Error())

		return
	}

	block, _ := pem.Decode(clientCertificateBytes)
	if block == nil {
		resp.Diagnostics.AddError("failed to decode client certificate", "failed to parse PEM block")

		return
	}

	x509Cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		resp.Diagnostics.AddError("failed to parse client certificate", err.Error())

		return
	}

	// check if NotAfter expires in a month
	if x509Cert.NotAfter.Before(OverridableTimeFunc().AddDate(0, 1, 0)) {
		tflog.Info(ctx, "client certificate expires in a month, regenerating")

		var obj types.Object

		diags := req.State.Get(ctx, &obj)
		resp.Diagnostics.Append(diags...)

		if resp.Diagnostics.HasError() {
			return
		}

		var config talosMachineSecretsResourceModelV1

		diags = obj.As(ctx, &config, basetypes.ObjectAsOptions{
			UnhandledNullAsEmpty:    true,
			UnhandledUnknownAsEmpty: true,
		})
		resp.Diagnostics.Append(diags...)

		if resp.Diagnostics.HasError() {
			return
		}

		secretsBundle, err := machineSecretsToSecretsBundle(config)
		if err != nil {
			resp.Diagnostics.AddError("failed to convert machine secrets to secrets bundle", err.Error())

			return
		}

		if secretsBundle.Clock == nil {
			secretsBundle.Clock = secrets.NewFixedClock(time.Now())
		}

		state, err := secretsBundleTomachineSecrets(secretsBundle)
		if err != nil {
			resp.Diagnostics.AddError("failed to convert secrets bundle to machine secrets", err.Error())

			return
		}

		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("client_configuration").AtName("ca_certificate"), &state.ClientConfiguration.CA)...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("client_configuration").AtName("client_certificate"), &state.ClientConfiguration.Cert)...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("client_configuration").AtName("client_key"), &state.ClientConfiguration.Key)...)

		if resp.Diagnostics.HasError() {
			return
		}
	}
}

func (r *talosMachineSecretsResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}

const postQuantumDescription = "Experimental: whether the Talos API certificate authority is post-quantum (ML-DSA). " +
	"When `true`, a post-quantum CA is generated, which requires `talos_version` v1.15 or newer. " +
	"When `false`, a classic CA is generated. When unset, the Talos default is used (currently a classic CA). " +
	"After the secrets are generated, it holds the type of the generated CA, and it is set from the CA when a secrets bundle is imported. " +
	"The Kubernetes and etcd CAs are not affected, as they do not support ML-DSA. Changing it replaces the secrets."

// postQuantumMinTalosVersion is the oldest Talos version which supports a post-quantum CA.
const postQuantumMinTalosVersion = "v1.15"

// postQuantumBundleOptions returns the secrets bundle options for the post_quantum attribute.
//
// A post-quantum CA is requested only when post_quantum is true. Unset (null) uses the Talos default.
// The Talos secrets API has no option to force a classic CA, but a classic one is the Talos default,
// so false gets one too (if the default ever changes, Terraform reports the generated value as
// inconsistent with the configured false, instead of silently generating a post-quantum CA).
func postQuantumBundleOptions(postQuantum types.Bool) []secrets.Option {
	if postQuantum.IsNull() || postQuantum.IsUnknown() || !postQuantum.ValueBool() {
		return nil
	}

	return []secrets.Option{secrets.WithPQC(secrets.PKITalos)}
}

// validatePostQuantumTalosVersion fails when a post-quantum CA is requested with a Talos version
// contract which does not support it.
//
// Unknown values are skipped (they are validated again once known), and an unset talos_version
// uses the provider default (the Talos version the provider is built with).
func validatePostQuantumTalosVersion(postQuantum types.Bool, talosVersion types.String) diag.Diagnostics {
	var diags diag.Diagnostics

	if postQuantum.IsNull() || postQuantum.IsUnknown() || !postQuantum.ValueBool() || talosVersion.IsUnknown() {
		return diags
	}

	version := talosVersion.ValueString()
	if version == "" {
		version = semver.MajorMinor(gendata.VersionTag)
	}

	versionContract, err := validateVersionContract(version)
	if err != nil {
		// an invalid talos_version is reported by its own validator
		return diags
	}

	if !versionContract.PQCSupported() {
		diags.AddAttributeError(
			path.Root("post_quantum"),
			"post_quantum requires Talos "+postQuantumMinTalosVersion+" or newer",
			fmt.Sprintf("A post-quantum Talos API CA requires talos_version %s or newer, but talos_version is %q.", postQuantumMinTalosVersion, version),
		)
	}

	return diags
}

// postQuantumFromState tells whether the Talos API CA (machine_secrets.certs.os.cert) in the state is post-quantum.
func postQuantumFromState(ctx context.Context, state tfsdk.State) (types.Bool, error) {
	var osCert types.String

	if diags := state.GetAttribute(ctx, path.Root("machine_secrets").AtName("certs").AtName("os").AtName("cert"), &osCert); diags.HasError() {
		return types.BoolNull(), fmt.Errorf("failed to read the Talos API CA from the state: %v", diags)
	}

	if osCert.IsNull() || osCert.IsUnknown() {
		return types.BoolNull(), errors.New("no Talos API CA in the state")
	}

	return postQuantumFromOSCert(osCert.ValueString())
}

// postQuantumFromOSCert tells whether the base64 encoded PEM Talos API CA certificate is post-quantum.
func postQuantumFromOSCert(osCert string) (types.Bool, error) {
	certBytes, err := base64ToBytes(osCert)
	if err != nil {
		return types.BoolNull(), fmt.Errorf("failed to decode the Talos API CA: %w", err)
	}

	block, _ := pem.Decode(certBytes)
	if block == nil {
		return types.BoolNull(), errors.New("failed to decode the Talos API CA: no PEM block")
	}

	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return types.BoolNull(), fmt.Errorf("failed to parse the Talos API CA: %w", err)
	}

	return types.BoolValue(secrets.IsPQC(crt)), nil
}

// postQuantumPlanModifier plans post_quantum, and requires replacement when it changes.
//
//   - create: the configured value, or unknown when unset (computed from the generated CA).
//   - existing resource, unset: the value in the state, so there is no diff.
//   - existing resource, unknown (e.g. from another resource): stays unknown, and requires replacement,
//     as the secrets can't be changed in place if it turns out to differ.
//   - existing resource, set: requires replacement when it differs from the state.
//     State written before the attribute existed has it null, which is a classic CA (false).
func postQuantumPlanModifier() planmodifier.Bool {
	return &postQuantumModifier{}
}

type postQuantumModifier struct{}

var _ planmodifier.Bool = (*postQuantumModifier)(nil)

func (m *postQuantumModifier) Description(_ context.Context) string {
	return "keeps the current post_quantum value when unset, and requires replacement when it changes"
}

func (m *postQuantumModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (m *postQuantumModifier) PlanModifyBool(_ context.Context, req planmodifier.BoolRequest, resp *planmodifier.BoolResponse) {
	// create: keep the configured value, or unknown when unset
	if req.State.Raw.IsNull() {
		return
	}

	// destroy
	if req.Plan.Raw.IsNull() {
		return
	}

	if req.ConfigValue.IsUnknown() {
		// keep the plan unknown, it might differ from the state
		resp.RequiresReplace = true

		return
	}

	if req.ConfigValue.IsNull() {
		// unset: keep what the secrets were generated with
		resp.PlanValue = req.StateValue

		return
	}

	if req.ConfigValue.ValueBool() != req.StateValue.ValueBool() { // null state counts as false
		resp.RequiresReplace = true
	}
}

func talosMachineFeaturesVersionDefaults() planmodifier.String {
	return &talosMachineFeaturesVersionPlanModifier{}
}

type talosMachineFeaturesVersionPlanModifier struct{}

var _ planmodifier.String = (*talosMachineFeaturesVersionPlanModifier)(nil)

func (apm *talosMachineFeaturesVersionPlanModifier) Description(_ context.Context) string {
	return "sets default value for talos_version if not set"
}

func (apm *talosMachineFeaturesVersionPlanModifier) MarkdownDescription(ctx context.Context) string {
	return apm.Description(ctx)
}

func (apm *talosMachineFeaturesVersionPlanModifier) PlanModifyString(_ context.Context, req planmodifier.StringRequest, res *planmodifier.StringResponse) {
	if req.ConfigValue.IsUnknown() {
		return
	}

	// setting default value
	if req.PlanValue.IsUnknown() || req.PlanValue.IsNull() {
		res.PlanValue = basetypes.NewStringValue(semver.MajorMinor(gendata.VersionTag))

		return
	}

	planValue := "v" + strings.TrimPrefix(req.PlanValue.ValueString(), "v")
	stateValue := "v" + strings.TrimPrefix(req.StateValue.ValueString(), "v")

	if semver.Compare(planValue, stateValue) < 0 {
		res.RequiresReplace = true
	}
}

func (r *talosMachineSecretsResource) UpgradeState(_ context.Context) map[int64]resource.StateUpgrader {
	return map[int64]resource.StateUpgrader{
		0: {
			PriorSchema: &schema.Schema{
				Attributes: map[string]schema.Attribute{
					"id": schema.StringAttribute{
						Computed: true,
					},
					"talos_version": schema.StringAttribute{
						Optional: true,
					},
					"machine_secrets": schema.StringAttribute{
						Computed: true,
					},
				},
			},
			StateUpgrader: func(ctx context.Context, req resource.UpgradeStateRequest, resp *resource.UpgradeStateResponse) {
				var priorStateData talosMachineSecretsResourceModelV0

				diags := req.State.Get(ctx, &priorStateData)
				resp.Diagnostics.Append(diags...)

				if resp.Diagnostics.HasError() {
					return
				}

				var secretsBundle *secrets.Bundle
				if err := yaml.Unmarshal([]byte(priorStateData.MachineSecrets.ValueString()), &secretsBundle); err != nil {
					resp.Diagnostics.AddError("failed to unmarshal machine secrets", err.Error())

					return
				}

				state, err := secretsBundleTomachineSecrets(secretsBundle)
				if err != nil {
					resp.Diagnostics.AddError("failed to convert secrets bundle to machine secrets", err.Error())

					return
				}

				state.TalosVersion = basetypes.NewStringValue("v1.3")

				if secretsBundle.Secrets.AESCBCEncryptionSecret != "" {
					state.TalosVersion = basetypes.NewStringValue("v1.2")
				}

				// Set state to fully populated data
				diags = resp.State.Set(ctx, &state)
				resp.Diagnostics.Append(diags...)

				if resp.Diagnostics.HasError() {
					return
				}
			},
		},
	}
}

func (r *talosMachineSecretsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID

	if _, err := os.Stat(id); err != nil {
		resp.Diagnostics.AddError("failed to import state", err.Error())

		return
	}

	secretBytes, err := os.ReadFile(id)
	if err != nil {
		resp.Diagnostics.AddError("failed to read machine secrets file", err.Error())

		return
	}

	var secretsBundle *secrets.Bundle
	if err = yaml.Unmarshal(secretBytes, &secretsBundle); err != nil {
		resp.Diagnostics.AddError("failed to unmarshal machine secrets", err.Error())

		return
	}

	state, err := secretsBundleTomachineSecrets(secretsBundle)
	if err != nil {
		resp.Diagnostics.AddError("failed to convert secrets bundle to machine secrets", err.Error())

		return
	}

	state.TalosVersion = basetypes.NewStringValue("v1.3")

	if secretsBundle.Secrets.AESCBCEncryptionSecret != "" {
		state.TalosVersion = basetypes.NewStringValue("v1.2")
	}

	// a post-quantum CA needs at least Talos 1.15, and the actual version can't be told from the
	// bundle, so use the oldest contract which supports it (like v1.3 / v1.2 above)
	if state.PostQuantum.ValueBool() {
		state.TalosVersion = basetypes.NewStringValue("v1.15")
	}

	// Set state to fully populated data
	diags := resp.State.Set(ctx, &state)
	resp.Diagnostics.Append(diags...)

	if resp.Diagnostics.HasError() {
		return
	}
}
