// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package verify

import (
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	test "github.com/google/go-sev-guest/testing"
	"github.com/google/go-sev-guest/verify/testdata"
	"github.com/google/go-sev-guest/verify/trust"
)

// sienaNow is within the validity period of testdata.SienaVcekBytes.
var sienaNow = time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)

// sienaVcekURL is the KDS URL for the VCEK of testdata.SienaAttestationBytes, built from the
// report's CHIP_ID and REPORTED_TCB under the Genoa product line.
const sienaVcekURL = "https://kdsintf.amd.com/vcek/v1/Genoa/7b0405d8d174e1b268080638e8f0716a2c8502d2ef192c6071676cc4c395680b3d63deed54922ce0c075b0aa4d10dbacf8ff87046e385eff49241fe40ee4cc4f?blSPL=12&snpSPL=28&teeSPL=0&ucodeSPL=28"

// sienaAttestation returns raw with the Siena VCEK and the embedded Genoa ASK and ARK.
func sienaAttestation(t *testing.T, raw []byte) *spb.Attestation {
	t.Helper()
	report, err := abi.ReportToProto(raw)
	if err != nil {
		t.Fatalf("abi.ReportToProto(_) = _, %v, want nil", err)
	}
	ask, ark, err := kds.ParseProductCertChain(trust.AskArkGenoaVcekBytes)
	if err != nil {
		t.Fatalf("kds.ParseProductCertChain(Genoa) = _, _, %v, want nil", err)
	}
	return &spb.Attestation{
		Report: report,
		CertificateChain: &spb.CertificateChain{
			VcekCert: testdata.SienaVcekBytes,
			AskCert:  ask,
			ArkCert:  ark,
		},
	}
}

func TestRealSienaReportProduct(t *testing.T) {
	report, err := abi.ReportToProto(testdata.SienaAttestationBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := report.GetCpuid1EaxFms(), uint32(0x00aa0f02); got != want {
		t.Fatalf("report Cpuid1EaxFms = 0x%x, want 0x%x", got, want)
	}
	product := abi.SevProductFromCpuid1Eax(report.GetCpuid1EaxFms())
	if product.GetName() != spb.SevProduct_SEV_PRODUCT_SIENA || product.GetMachineStepping().GetValue() != 2 {
		t.Errorf("report product = %v, want SEV_PRODUCT_SIENA stepping 2", product)
	}
	if got := kds.ProductLineFromFms(report.GetCpuid1EaxFms()); got != "Genoa" {
		t.Errorf("kds.ProductLineFromFms(0x%x) = %q, want \"Genoa\"", report.GetCpuid1EaxFms(), got)
	}
}

func TestRealSienaAttestationVerification(t *testing.T) {
	siena := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_SIENA}
	t.Run("certificates in attestation", func(t *testing.T) {
		for _, product := range []*spb.SevProduct{nil, siena} {
			opts := &Options{DisableCertFetching: true, Now: sienaNow, Product: product}
			if err := SnpAttestation(sienaAttestation(t, testdata.SienaAttestationBytes), opts); err != nil {
				t.Errorf("SnpAttestation(Siena, %+v) = %v, want nil", opts, err)
			}
		}
	})
	t.Run("certificates from KDS", func(t *testing.T) {
		trust.ClearProductCertCache()
		// The getter answers only the Genoa URLs; any other request fails.
		getter := test.SimpleGetter(map[string][]byte{
			"https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain": trust.AskArkGenoaVcekBytes,
			sienaVcekURL: testdata.SienaVcekBytes,
		})
		opts := &Options{Getter: getter, Now: sienaNow}
		if err := RawSnpReport(testdata.SienaAttestationBytes, opts); err != nil {
			t.Errorf("RawSnpReport(Siena, _) = %v, want nil", err)
		}
	})
}

func TestRealSienaAttestationRejected(t *testing.T) {
	milanRoots := trust.AMDRootCertsProduct("Genoa")
	if err := milanRoots.FromKDSCertBytes(trust.AskArkMilanVcekBytes); err != nil {
		t.Fatal(err)
	}
	tcs := []struct {
		name    string
		report  func([]byte)
		chain   func(*spb.CertificateChain)
		opts    func(*Options)
		wantErr string
	}{
		{
			name:    "measurement bit flipped",
			report:  func(r []byte) { r[0x90] ^= 1 },
			wantErr: "report signature verification error",
		},
		{
			name: "CPUID model claims Genoa",
			// CPUID_MOD_ID is the byte at offset 0x189.
			report:  func(r []byte) { r[0x189] = 0x11 },
			wantErr: "report signature verification error",
		},
		{
			name:    "Milan VCEK",
			chain:   func(c *spb.CertificateChain) { c.VcekCert = testdata.VcekBytes },
			wantErr: "SEV-Milan not expected",
		},
		{
			name: "only Milan roots trusted",
			opts: func(o *Options) {
				o.TrustedRoots = map[string][]*trust.AMDRootCerts{"Genoa": {milanRoots}}
			},
			wantErr: "signed by unknown authority",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			raw := append([]byte{}, testdata.SienaAttestationBytes...)
			if tc.report != nil {
				tc.report(raw)
			}
			attestation := sienaAttestation(t, raw)
			if tc.chain != nil {
				tc.chain(attestation.CertificateChain)
			}
			opts := &Options{DisableCertFetching: true, Now: sienaNow}
			if tc.opts != nil {
				tc.opts(opts)
			}
			if err := SnpAttestation(attestation, opts); !test.Match(err, tc.wantErr) {
				t.Errorf("SnpAttestation(%s) = %v, want error %q", tc.name, err, tc.wantErr)
			}
		})
	}
}
