// Copyright 2022 Google LLC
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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-sev-guest/abi"
	sg "github.com/google/go-sev-guest/client"
	"github.com/google/go-sev-guest/kds"
	cpb "github.com/google/go-sev-guest/proto/check"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	test "github.com/google/go-sev-guest/testing"
	testclient "github.com/google/go-sev-guest/testing/client"
	"github.com/google/go-sev-guest/verify/testdata"
	"github.com/google/go-sev-guest/verify/trust"
	"github.com/google/logger"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

var (
	signMu       sync.Once
	signer       *test.AmdSigner
	requireCache = flag.Bool("require_cert_cache", true,
		"If true, hardware tests depend on host cache of endorsement key certificates")
	insecureRandomness = rand.New(rand.NewSource(0xc0de))
)

func initSigner() {

	newSigner, err := test.DefaultTestOnlyCertChain(test.GetProductName(), time.Now())
	if err != nil { // Unexpected
		panic(err)
	}
	signer = newSigner
}

func TestMain(m *testing.M) {
	logger.Init("VerifyTestLog", false, false, os.Stderr)
	os.Exit(m.Run())
}

func TestEmbeddedCertsAppendixB3Expectations(t *testing.T) {
	// https://www.amd.com/system/files/TechDocs/55766_SEV-KM_API_Specification.pdf
	// Appendix B.1
	for _, root := range trust.DefaultRootCerts {
		// Genoa does not use the deprecated key format.
		if root.ArkSev == nil || root.AskSev == nil {
			continue
		}
		if err := validateAskSev(root); err != nil {
			t.Errorf("Embedded ASK failed validation: %v", err)
		}
		if err := validateArkSev(root); err != nil {
			t.Errorf("Embedded ARK failed validation: %v", err)
		}
	}
}

func TestFakeCertsKDSExpectations(t *testing.T) {
	for _, productLine := range kds.ProductLineCpuid {
		signer, err := test.DefaultTestOnlyCertChain(productLine+"-B0", time.Now())
		if err != nil {
			t.Fatalf("no quote provider for productLine %s: %v", productLine, err)
		}

		root := trust.AMDRootCertsProduct(productLine)
		root.ProductCerts = &trust.ProductCerts{
			Ark: signer.Ark,
			Ask: signer.Ask,
		}
		// No ArkSev or AskSev intentionally for test certs.
		if err := validateArkX509(root); err != nil {
			t.Errorf("fake ARK validation error: %v", err)
		}
		if err := validateAskX509(root); err != nil {
			t.Errorf("fake ASK validation error: %v", err)
		}
	}
}

func TestParseVcekCert(t *testing.T) {
	cert, err := x509.ParseCertificate(testdata.VcekBytes)
	if err != nil {
		t.Errorf("could not parse valid VCEK certificate: %v", err)
	}
	knownProductLine := ""
	if _, err := validateKDSCertificateProductNonspecific(cert, abi.VcekReportSigner, knownProductLine); err != nil {
		t.Errorf("could not validate valid VCEK certificate: %v", err)
	}
}

func TestVerifyVcekCert(t *testing.T) {
	// This certificate is committed regardless of its expiration date, but we'll adjust the
	// CurrentTime to compare against so that the validity with respect to time is always true.
	root := new(trust.AMDRootCerts)
	if err := root.FromKDSCertBytes(trust.AskArkMilanVcekBytes); err != nil {
		t.Fatalf("could not read Milan certificate file: %v", err)
	}
	vcek, err := x509.ParseCertificate(testdata.VcekBytes)
	if err != nil {
		t.Errorf("could not parse valid VCEK certificate: %v", err)
	}
	now := time.Date(2022, time.September, 24, 1, 0, 0, 0, time.UTC)
	opts := root.X509Options(now, abi.VcekReportSigner)
	if opts == nil {
		t.Fatalf("root x509 certificates missing: %v", root)
		return
	}
	// This time is within the 25 year lifespan of the Milan product.
	chains, err := vcek.Verify(*opts)
	if err != nil {
		t.Errorf("could not verify VCEK certificate: %v", err)
	}
	if len(chains) != 1 {
		t.Fatalf("x509 verification returned %d chains, want 1", len(chains))
	}
	if len(chains[0]) != 3 {
		t.Fatalf("x509 verification returned a chain of length %d, want length 3", len(chains[0]))
	}
	if !chains[0][0].Equal(vcek) {
		t.Errorf("VCEK verification chain did not start with the VCEK certificate: %v", chains[0][0])
	}
	if !chains[0][1].Equal(root.ProductCerts.Ask) {
		t.Errorf("VCEK verification chain did not step to with the ASK certificate: %v", chains[0][1])
	}
	if !chains[0][2].Equal(root.ProductCerts.Ark) {
		t.Errorf("VCEK verification chain did not end with the ARK certificate: %v", chains[0][2])
	}
}

func TestSnpReportSignature(t *testing.T) {
	tests := test.TestCases()
	now := time.Date(2022, time.May, 3, 9, 0, 0, 0, time.UTC)
	qps := map[uint32]*test.QuoteProvider{}
	for fms, productLine := range kds.ProductLineCpuid {
		p, _ := kds.ParseProductLine(productLine)
		if p == nil {
			t.Fatal("productLine parsing failed")
		}
		qp, err := test.TcQuoteProvider(tests, &test.DeviceOptions{Now: now, Product: p})
		if err != nil {
			t.Fatal(err)
		}
		qps[fms] = qp
	}
	for _, tc := range tests {
		if testclient.SkipUnmockableTestCase(&tc) {
			continue
		}
		fms := fmsFromReport(t, tc.Output[:])
		qp := qps[fms&^0xf]
		if qp == nil {
			t.Fatalf("No quote provider for fms 0x%x", fms)
		}
		// Does the Raw report match expectations?
		rawcombo, err := qp.GetRawQuote(tc.Input)
		if !test.Match(err, tc.WantErr) || (tc.WantErr == "" && len(rawcombo) < abi.ReportSize) {
			t.Fatalf("GetRawQuote(qp, %v) = %v, %v. Want err: %q", tc.Input, rawcombo, err, tc.WantErr)
		}
		if tc.WantErr == "" {
			raw := rawcombo[:abi.ReportSize]
			got := abi.SignedComponent(raw)
			want := abi.SignedComponent(tc.Output[:])
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("%s: GetRawReport(%v) = %v, want %v\nDiff (-want, +got): %s", tc.Name, tc.Input, got, want, diff)
			}
			key := qp.Device.Signer.Vcek
			if tc.EK == test.KeyChoiceVlek {
				key = qp.Device.Signer.Vlek
			}
			if err := SnpReportSignature(raw, key); err != nil {
				t.Errorf("signature with test keys did not verify: %v", err)
			}
		}
	}
}

func TestKdsMetadataLogic(t *testing.T) {
	signMu.Do(initSigner)
	asn1Zero, _ := asn1.Marshal(0)
	productName, _ := asn1.MarshalWithParams("Cookie-B0", "ia5")
	var hwid [64]byte
	asn1Hwid, _ := asn1.Marshal(hwid[:])
	tests := []struct {
		name    string
		builder test.AmdSignerBuilder
		wantErr string
	}{
		{
			name:    "no error",
			builder: test.AmdSignerBuilder{Keys: signer.Keys},
		},
		{
			name: "ARK issuer country",
			builder: test.AmdSignerBuilder{
				Keys: signer.Keys,
				ArkCustom: test.CertOverride{
					Issuer:  &pkix.Name{Country: []string{"Canada"}},
					Subject: &pkix.Name{Country: []string{"Canada"}},
				},
			},
			wantErr: "VCEK could not be verified by any trusted roots",
		},
		{
			name: "ARK wrong CRL",
			builder: test.AmdSignerBuilder{
				Keys: signer.Keys,
				ArkCustom: test.CertOverride{
					CRLDistributionPoints: []string{"http://example.com"},
				},
			},
			wantErr: "VCEK could not be verified by any trusted roots",
		},
		{
			name: "ARK too many CRLs",
			builder: test.AmdSignerBuilder{
				Keys: signer.Keys,
				ArkCustom: test.CertOverride{
					CRLDistributionPoints: []string{fmt.Sprintf("https://kdsintf.amd.com/vcek/v1/%s/crl", test.GetProductLine()), "http://example.com"},
				},
			},
			wantErr: "VCEK could not be verified by any trusted roots",
		},
		{
			name: "ASK subject state",
			builder: test.AmdSignerBuilder{
				Keys: signer.Keys,
				ArkCustom: test.CertOverride{
					Subject: &pkix.Name{
						Country:  []string{"US"},
						Locality: []string{"Santa Clara"},
						Province: []string{"TX"},
					},
				},
			},
			wantErr: "VCEK could not be verified by any trusted roots",
		},
		{
			name: "VCEK unknown product",
			builder: test.AmdSignerBuilder{
				Keys: signer.Keys,
				VcekCustom: test.CertOverride{
					Extensions: []pkix.Extension{
						{
							Id:    kds.OidStructVersion,
							Value: asn1Zero,
						},
						{
							Id:    kds.OidProductName1,
							Value: productName,
						},
						{
							Id:    kds.OidBlSpl,
							Value: asn1Zero,
						},
						{
							Id:    kds.OidTeeSpl,
							Value: asn1Zero,
						},
						{
							Id:    kds.OidSnpSpl,
							Value: asn1Zero,
						},
						{
							Id:    kds.OidSpl4,
							Value: asn1Zero,
						},
						{
							Id:    kds.OidSpl5,
							Value: asn1Zero,
						},
						{
							Id:    kds.OidSpl6,
							Value: asn1Zero,
						},
						{
							Id:    kds.OidSpl7,
							Value: asn1Zero,
						},
						{
							Id:    kds.OidUcodeSpl,
							Value: asn1Zero,
						},
						{
							Id:    kds.OidHwid,
							Value: asn1Hwid,
						},
					},
				},
			},
			// Unchanged: VCEK basic parsing and validation occur before the root certificate comparison.
			wantErr: "unknown product",
		},
	}
	for _, tc := range tests {
		bcopy := tc.builder
		newSigner, err := (&bcopy).TestOnlyCertChain()
		if err != nil {
			t.Errorf("%+v.TestOnlyCertChain() errored unexpectedly: %v", tc.builder, err)
			continue
		}
		// Trust the test-generated root if the test should pass. Otherwise, other root logic
		// won't get tested.
		options := &Options{
			TrustedRoots: map[string][]*trust.AMDRootCerts{test.GetProductLine(): {func() *trust.AMDRootCerts {
				r := trust.AMDRootCertsProduct(test.GetProductLine())
				r.ProductCerts = &trust.ProductCerts{
					Ark: newSigner.Ark,
					Ask: newSigner.Ask,
				}
				return r
			}()},
			},
			Now:     time.Date(1, time.January, 5, 0, 0, 0, 0, time.UTC),
			Product: abi.DefaultSevProduct(),
		}
		if tc.wantErr != "" {
			options = &Options{Product: abi.DefaultSevProduct()}
		}
		vcekPem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newSigner.Vcek.Raw})
		vcek, _, err := verifyCerts(&spb.CertificateChain{VcekCert: vcekPem, AskCert: newSigner.Ask.Raw, ArkCert: newSigner.Ark.Raw}, abi.VcekReportSigner, "", options.Product, options)
		if !test.Match(err, tc.wantErr) {
			t.Errorf("%s: verifyCerts(...) = %+v, %v did not error as expected. Want %q", tc.name, vcek, err, tc.wantErr)
		}
	}
}

func TestCRLRootValidity(t *testing.T) {
	// Tests that the CRL is signed by the ARK.
	signMu.Do(initSigner)
	now := time.Date(2022, time.June, 14, 12, 0, 0, 0, time.UTC)

	ark2, err := rsa.GenerateKey(insecureRandomness, 4096)
	if err != nil {
		t.Fatal(err)
	}
	sb := &test.AmdSignerBuilder{
		ProductName:      test.GetProductName(),
		ArkCreationTime:  now,
		AskCreationTime:  now,
		VcekCreationTime: now,
		CSPID:            "go-sev-guest",
		Keys: &test.AmdKeys{
			Ark:  ark2,
			Ask:  signer.Keys.Ask,
			Asvk: signer.Keys.Asvk,
			Vcek: signer.Keys.Vcek,
			Vlek: signer.Keys.Vlek,
		},
		VcekCustom: test.CertOverride{
			SerialNumber: big.NewInt(0xd),
		},
		AskCustom: test.CertOverride{
			SerialNumber: big.NewInt(0x8088),
		},
	}
	signer2, err := sb.TestOnlyCertChain()
	if err != nil {
		t.Fatal(err)
	}

	afterCreation := now.Add(1 * time.Minute)
	template := &x509.RevocationList{
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
		RevokedCertificates: []pkix.RevokedCertificate{
			// The default fake VCEK serial number is 0.
			{SerialNumber: big.NewInt(0), RevocationTime: afterCreation},
			{SerialNumber: big.NewInt(0x8088), RevocationTime: afterCreation},
		},
		Number: big.NewInt(1),
	}
	root := trust.AMDRootCertsProduct(test.GetProductLine())
	root.ProductCerts = &trust.ProductCerts{
		Ark: signer.Ark,
		Ask: signer.Ask,
	}

	// Now try signing a CRL with a different root that certifies Vcek with a different serial number.
	crl, err := x509.CreateRevocationList(insecureRandomness, template, signer2.Ark, signer2.Keys.Ark)
	if err != nil {
		t.Fatal(err)
	}
	g2 := test.SimpleGetter(
		map[string][]byte{
			fmt.Sprintf("https://kdsintf.amd.com/vcek/v1/%s/crl", test.GetProductLine()): crl,
		},
	)

	for name, vcekNotRevoked := range map[string]func(*trust.AMDRootCerts, *x509.Certificate, *Options) error{
		"VcekNotRevoked": VcekNotRevoked,
		"VcekNotRevokedContext": func(r *trust.AMDRootCerts, c *x509.Certificate, o *Options) error {
			return VcekNotRevokedContext(context.Background(), r, c, o)
		},
	} {
		t.Run(name, func(t *testing.T) {
			wantErr := "CRL is not signed by ARK"
			if err := vcekNotRevoked(root, signer2.Vcek, &Options{Getter: g2}); !test.Match(err, wantErr) {
				t.Errorf("Bad Root: VcekNotRevoked(%v) did not error as expected. Got %v, want %v", signer.Vcek, err, wantErr)
			}

			// Finally try checking a VCEK that's signed by a revoked ASK.
			root2 := trust.AMDRootCertsProduct(test.GetProductLine())
			root2.ProductCerts = &trust.ProductCerts{
				Ark: signer2.Ark,
				Ask: signer2.Ask,
			}
			wantErr2 := "ASK was revoked at 2022-06-14 12:01:00 +0000 UTC"
			if err := vcekNotRevoked(root2, signer2.Vcek, &Options{Getter: g2}); !test.Match(err, wantErr2) {
				t.Errorf("Bad ASK: VcekNotRevoked(%v) did not error as expected. Got %v, want %v", signer.Vcek, err, wantErr2)
			}

		})
	}
}

type reportGetter func(sg.QuoteProvider, [64]byte) (*spb.Attestation, error)
type reportGetterProfile struct {
	name           string
	getter         reportGetter
	skipVlek       bool
	skipNoCache    bool
	badRootErr     string
	vlekOnly       bool
	vlekErr        string
	vlekBadRootErr string
}
type providerCache struct {
	tcs     []test.TestCase
	opts    *test.DeviceOptions
	entries map[uint32]*providerData
}
type providerData struct {
	qp       sg.QuoteProvider
	badRoots map[string][]*trust.AMDRootCerts
	opts     *Options
}

func (p *providerCache) getStore() map[uint32]*providerData {
	if p.entries == nil {
		p.entries = map[uint32]*providerData{}
	}
	return p.entries
}

func (p *providerCache) forceProvider(t testing.TB, fms uint32) *providerData {
	store := p.getStore()
	if data, ok := store[fms]; ok {
		return data
	}
	dopts := *p.opts
	dopts.Product = abi.SevProductFromCpuid1Eax(fms)
	qp, goodRoots, badRoots, kds := testclient.GetSevQuoteProvider(p.tcs, &dopts, t)

	// Trust the test device's root certs.
	options := &Options{
		TrustedRoots:        goodRoots,
		Getter:              kds,
		Product:             dopts.Product,
		DisableCertFetching: *requireCache && !sg.UseDefaultSevGuest(),
	}
	data := &providerData{
		qp:       qp,
		badRoots: badRoots,
		opts:     options,
	}
	store[fms] = data
	return data
}

func fullQuoteTest(t *testing.T, pd *providerData, getReport *reportGetterProfile, tc *test.TestCase) {
	// On real hardware, skip tests that represent being on a different platform.
	if pd.qp == nil {
		t.Skip()
		return
	}
	ereport, err := getReport.getter(pd.qp, tc.Input)
	if !test.Match(err, tc.WantErr) {
		t.Fatalf("(d, %v) = %v, %v. Want err: %v", tc.Input, ereport, err, tc.WantErr)
	}
	if tc.WantErr != "" {
		return
	}
	var wantAttestationErr string
	if tc.EK == test.KeyChoiceVlek && getReport.vlekErr != "" {
		wantAttestationErr = getReport.vlekErr
	}
	for name, snpAttestation := range snpAttestationFuncs {
		if err := snpAttestation(ereport, pd.opts); !test.Match(err, wantAttestationErr) {
			t.Errorf("%s(%v) = %v. Want err: %q", name, ereport, err, wantAttestationErr)
		}

		wantBad := getReport.badRootErr
		if tc.EK == test.KeyChoiceVlek && getReport.vlekBadRootErr != "" {
			wantBad = getReport.vlekBadRootErr
		}
		badOptions := &Options{TrustedRoots: pd.badRoots, Getter: pd.opts.Getter, Product: pd.opts.Product}
		if err := snpAttestation(ereport, badOptions); !test.Match(err, wantBad) {
			t.Errorf("%s(_) bad root test errored unexpectedly: %v, want %s",
				name, err, wantBad)
		}
	}
}

var snpAttestationFuncs = map[string]func(attestation *spb.Attestation, options *Options) error{
	"SnpAttestation": SnpAttestation,
	"SnpAttestationContext": func(attestation *spb.Attestation, options *Options) error {
		return SnpAttestationContext(context.Background(), attestation, options)
	},
}

func fmsFromReport(t testing.TB, report []byte) uint32 {
	fms := abi.FmsToCpuid1Eax(report[0x188], report[0x189], report[0x18A])
	if fms == 0 {
		fms = abi.MaskedCpuid1EaxFromSevProduct(test.GetProduct(t))
	}
	return fms
}

// TestOpenGetExtendedReportVerifyClose tests the SnpAttestation function for the deprecated ioctl
// API.
func TestOpenGetExtendedReportVerifyClose(t *testing.T) {
	tests := test.TestCases()
	reportOnly := func(qp sg.QuoteProvider, input [64]byte) (*spb.Attestation, error) {
		attestation, err := sg.GetQuoteProto(qp, input)
		if err != nil {
			return nil, err
		}
		return &spb.Attestation{Report: attestation.Report}, nil
	}
	reportGetters := []*reportGetterProfile{
		{
			name:           "GetExtendedReport",
			getter:         sg.GetQuoteProto,
			badRootErr:     "error verifying VCEK certificate",
			vlekBadRootErr: "error verifying VLEK certificate",
		},
		{
			name:           "GetReport",
			getter:         reportOnly,
			badRootErr:     "error verifying VCEK certificate",
			vlekErr:        "VLEK certificate is missing",
			vlekBadRootErr: "VLEK certificate is missing",
			skipNoCache:    true,
		},
		{
			name: "GetReportVlek",
			getter: func(qp sg.QuoteProvider, input [64]byte) (*spb.Attestation, error) {
				attestation, err := reportOnly(qp, input)
				if err != nil {
					return nil, err
				}
				// If fake, we can provide the VLEK. Otherwise we have to error.
				if attestation.CertificateChain == nil {
					attestation.CertificateChain = &spb.CertificateChain{}
				}
				chain := attestation.CertificateChain
				// Forge VLEK signer info since all test cases assume VCEK.
				attestation.Report.SignerInfo = abi.ComposeSignerInfo(abi.SignerInfo{
					SigningKey: abi.VlekReportSigner,
				})
				if sg.UseDefaultSevGuest() {
					if td, ok := qp.(*test.QuoteProvider); ok {
						chain.VlekCert = td.Device.Signer.Vlek.Raw
					}
				}
				return attestation, nil
			},
			skipVlek:       !sg.UseDefaultSevGuest(),
			vlekOnly:       true,
			badRootErr:     "error verifying VLEK certificate",
			vlekBadRootErr: "error verifying VLEK certificate",
			skipNoCache:    true,
		},
	}
	providerCache := &providerCache{tcs: test.TestCases(), opts: &test.DeviceOptions{Now: time.Now()}}
	for _, tc := range tests {
		if testclient.SkipUnmockableTestCase(&tc) {
			t.Run(tc.Name, func(t *testing.T) { t.Skip() })
			continue
		}
		for _, getReport := range reportGetters {
			t.Run(tc.Name+"_"+getReport.name, func(t *testing.T) {
				if !sg.UseDefaultSevGuest() && tc.EK == test.KeyChoiceVlek {
					t.Skip()
					return
				}
				if getReport.skipVlek && tc.EK == test.KeyChoiceVlek {
					t.Skip()
					return
				}
				if getReport.vlekOnly && tc.EK != test.KeyChoiceVlek {
					t.Skip()
					return
				}
				if getReport.skipNoCache && *requireCache {
					t.Skip()
					return
				}
				// If the test case is for a v3 report and the products don't align with
				// the expected product, skip.
				fms := fmsFromReport(t, tc.Output[:])
				fullQuoteTest(t, providerCache.forceProvider(t, fms), getReport, &tc)
			})
		}
	}
}

// TestGetQuoteProviderVerify tests the SnpAttestation function for the configfs-tsm report API.
func TestGetQuoteProviderVerify(t *testing.T) {
	tests := test.TestCases()
	providerCache := &providerCache{tcs: tests, opts: &test.DeviceOptions{Now: time.Now()}}
	for _, tc := range tests {
		// configfs-tsm doesn't support the key choice parameter for getting an attestation report, and
		// it doesn't return firmware error codes.
		if testclient.SkipUnmockableTestCase(&tc) || tc.EK == test.KeyChoiceVlek {
			t.Run(tc.Name, func(t *testing.T) { t.Skip() })
			continue
		}
		t.Run(tc.Name+"_", func(t *testing.T) {
			pd := providerCache.forceProvider(t, fmsFromReport(t, tc.Output[:]))
			if pd.qp == nil {
				t.Skip()
				return
			}
			reportcerts, err := pd.qp.GetRawQuote(tc.Input)
			ereport, _ := abi.ReportCertsToProto(reportcerts)
			if tc.FwErr != abi.Success {
				if err == nil {
					t.Fatalf("(d, %v) = %v. Unexpected success given firmware error: %v", tc.Input, ereport, tc.FwErr)
				}
			} else if !test.Match(err, tc.WantErr) {
				t.Fatalf("(d, %v) = %v, %v. Want err: %v", tc.Input, ereport, err, tc.WantErr)
			}
			if tc.WantErr == "" {
				for name, snpAttestation := range snpAttestationFuncs {
					t.Run(name, func(t *testing.T) {
						var wantAttestationErr string
						if err := snpAttestation(ereport, pd.opts); !test.Match(err, wantAttestationErr) {
							t.Errorf("%s(%v) = %v. Want err: %q", name, ereport, err, wantAttestationErr)
						}
						badOptions := &Options{TrustedRoots: pd.badRoots, Getter: pd.opts.Getter, Product: pd.opts.Product}
						wantBad := "error verifying VCEK certificate"
						if err := snpAttestation(ereport, badOptions); !test.Match(err, wantBad) {
							t.Errorf("%s(_) bad root test errored unexpectedly: %v, want %s",
								name, err, wantBad)
						}
					})
				}
			}
		})
	}
}

func TestGetQuoteProviderVerifyProductNameSteppingMismatch(t *testing.T) {
	if !sg.UseDefaultSevGuest() {
		t.Skip("Cannot override true cpuid in hardware for negative testing")
		return
	}
	tests := test.TestCases()
	signerMilan0, err := test.DefaultTestOnlyCertChain("Milan-B0", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	qp, goodRoots, _, kds := testclient.GetSevQuoteProvider(tests, &test.DeviceOptions{
		Now:    time.Now(),
		Signer: signerMilan0,
		// Mismatch cpuid product with certs.
		Product: &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(1)},
	}, t)
	tc := tests[0]
	options := &Options{
		TrustedRoots:        goodRoots,
		Getter:              kds,
		DisableCertFetching: *requireCache && !sg.UseDefaultSevGuest(),
	}
	withProduct := func(p *spb.SevProduct) *Options {
		op := *options
		op.Product = p
		return &op
	}
	reportcerts, err := qp.GetRawQuote(tc.Input)
	if err != nil {
		t.Fatal(err)
	}
	ereport, _ := abi.ReportCertsToProto(reportcerts)
	ereport.Product = &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(1)}

	ops := []struct {
		name          string
		options       *Options
		workaround115 bool
		wantErr       string
	}{
		{
			name:          "no product expectation with workaround",
			options:       withProduct(nil),
			workaround115: true,
		},
		{
			name:    "no product expectation without workaround",
			options: withProduct(nil),
			wantErr: "0x0 is not 0x1", // verifyCerts error
		},
		{
			name:          "Milan expectation without stepping, with workaround",
			options:       withProduct(&spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN}),
			workaround115: true,
		},
		{
			name:    "Milan expectation without stepping without workaround",
			options: withProduct(&spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN}),
			wantErr: "0x0 is not 0x1", // verifyCerts error
		},
		{
			name:    "Milan-B1 expectation without workaround",
			options: withProduct(&spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(1)}),
			wantErr: "0x0 is not 0x1",
		},
		{
			name:          "Milan-B0 expectation with workaround",
			options:       withProduct(&spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(0)}),
			workaround115: true,
			// an explicit expectation should not step this check against CPUID.
			wantErr: "expected product stepping 0, got 1",
		},
		{
			name:    "Milan-B0 expectation without workaround",
			options: withProduct(&spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(0)}),
			wantErr: "expected product stepping 0, got 1",
		},
	}
	origWorkaround := *workaroundStepping
	defer func() { *workaroundStepping = origWorkaround }()

	for _, op := range ops {
		t.Run(op.name, func(t *testing.T) {
			*workaroundStepping = op.workaround115
			for name, snpAttestation := range snpAttestationFuncs {
				t.Run(name, func(t *testing.T) {
					if err := snpAttestation(ereport, op.options); !test.Match(err, op.wantErr) {
						t.Errorf("%s(%v, %v) = %v. Want err: %q", name, ereport, op.options, err, op.wantErr)
					}

				})
			}
		})
	}
}

func TestRealAttestationVerification(t *testing.T) {
	var nonce [64]byte
	copy(nonce[:], []byte{1, 2, 3, 4, 5})
	getter := test.SimpleGetter(
		map[string][]byte{
			"https://kdsintf.amd.com/vcek/v1/Milan/cert_chain": trust.AskArkMilanVcekBytes,
			// Use the VCEK's hwID and known TCB values to specify the URL its VCEK cert would be fetched from.
			"https://kdsintf.amd.com/vcek/v1/Milan/3ac3fe21e13fb0990eb28a802e3fb6a29483a6b0753590c951bdd3b8e53786184ca39e359669a2b76a1936776b564ea464cdce40c05f63c9b610c5068b006b5d?blSPL=2&snpSPL=5&teeSPL=0&ucodeSPL=68": testdata.VcekBytes,
		},
	)
	tcs := []struct {
		name    string
		product *spb.SevProduct
		wantErr string
	}{
		{
			name: "happy path",
			product: &spb.SevProduct{
				Name:            spb.SevProduct_SEV_PRODUCT_MILAN,
				MachineStepping: &wrapperspb.UInt32Value{Value: 0},
			},
		},
		{
			name: "bad vcek stepping",
			product: &spb.SevProduct{
				Name:            spb.SevProduct_SEV_PRODUCT_MILAN,
				MachineStepping: &wrapperspb.UInt32Value{Value: 12},
			},
			wantErr: "expected product stepping 12, got 0",
		},
	}
	for _, tc := range tcs {
		for name, rawSnpReport := range map[string]func([]byte, *Options) error{
			"RawSnpReport": RawSnpReport,
			"RawSnpReportContext": func(rawReport []byte, options *Options) error {
				return RawSnpReportContext(context.Background(), rawReport, options)
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Run(name, func(t *testing.T) {
					opts := &Options{Getter: getter, Product: tc.product}
					if err := rawSnpReport(testdata.AttestationBytes, opts); !test.Match(err, tc.wantErr) {
						t.Errorf("%s(_, %+v) = %v errored unexpectedly. Want %q", name, opts, err, tc.wantErr)
					}
				})
			})
		}
	}
}

func TestKDSCertBackdated(t *testing.T) {
	if !test.TestUseKDS() {
		t.Skip()
	}
	getter := test.GetKDS(t)
	// Throttle requests to KDS.
	time.Sleep(10 * time.Second)
	bytes, err := getter.Get(fmt.Sprintf("https://kdsintf.amd.com/vcek/v1/%s/3ac3fe21e13fb0990eb28a802e3fb6a29483a6b0753590c951bdd3b8e53786184ca39e359669a2b76a1936776b564ea464cdce40c05f63c9b610c5068b006b5d?blSPL=2&teeSPL=0&snpSPL=5&ucodeSPL=68", test.GetProductLine()))
	if err != nil {
		t.Skipf("Live KDS query failed: %v", err)
	}
	cert, err := x509.ParseCertificate(bytes)
	if err != nil {
		t.Fatalf("Could not parse live VCEK certificate: %v", err)
	}
	now := time.Now()
	if !cert.NotBefore.Before(now.Add(-23 * time.Hour)) {
		t.Fatalf("KDS has not backdated its certificates. NotBefore: %s, now: %s",
			cert.NotBefore.Format(time.RFC3339), now.Format(time.RFC3339))
	}
}

func TestV3KDSProduct(t *testing.T) {
	var tcs []test.TestCase
	for _, tc := range test.TestCases() {
		if tc.Output[0] == 3 {
			t.Logf("picked %s", tc.Name)
			tcs = append(tcs, tc)
		}
	}
	if len(tcs) == 0 {
		t.Fatalf("no test cases")
	}
	getter := test.SimpleGetter(map[string][]byte{
		"https://kdsintf.amd.com/vcek/v1/Milan/00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000?blSPL=0&snpSPL=0&teeSPL=0&ucodeSPL=0": []byte("milancert"),
		"https://kdsintf.amd.com/vcek/v1/Milan/cert_chain": trust.AskArkMilanVcekBytes,
		"https://kdsintf.amd.com/vcek/v1/Genoa/00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000?blSPL=0&snpSPL=0&teeSPL=0&ucodeSPL=0": []byte("genoacert"),
		"https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain": trust.AskArkGenoaVcekBytes,
	})
	options := &Options{
		TrustedRoots: map[string][]*trust.AMDRootCerts{},
		Now:          time.Date(1, time.January, 5, 0, 0, 0, 0, time.UTC),
		Product:      abi.DefaultSevProduct(),
		Getter:       getter,
	}
	for _, productLine := range []string{"Milan", "Genoa"} {
		r := trust.AMDRootCertsProduct(productLine)
		r.ProductCerts = &trust.ProductCerts{
			Ark: signer.Ark,
			Ask: signer.Ask,
		}
		options.TrustedRoots[productLine] = []*trust.AMDRootCerts{r}
	}
	var gotGenoa, gotMilan bool
	for _, tc := range tcs {
		t.Run(tc.Name, func(t *testing.T) {
			report, _ := abi.ReportToProto(tc.Output[:])
			a := &spb.Attestation{Report: report}
			if err := fillInAttestation(context.Background(), a, options, true); err != nil {
				t.Fatalf("fillInAttestation(%v, %v) = %v, want nil", a, options, err)
			}
			var want []byte
			switch report.Cpuid1EaxFms {
			case 0x00a00f10:
				want = []byte("milancert")
				gotMilan = true
			case 0x00a10f10:
				want = []byte("genoacert")
				gotGenoa = true
			}
			got := a.CertificateChain.VcekCert
			if !bytes.Equal(got, want) {
				t.Fatalf("certificate is %v, want %v", got, want)
			}
		})
	}
	if !gotMilan {
		t.Errorf("missed Milan case")
	}
	if !gotGenoa {
		t.Errorf("missed Genoa case")
	}
}

// TestForgedRootChainRejected acts as a regression test against attestation bypass.
// It ensures that even if an attacker completely forges an AMD-like certificate chain
// and signs a fake report, the public key pinning mechanism will reject it.
func TestForgedRootChainRejected(t *testing.T) {
	now := time.Now()
	crl := "https://kdsintf.amd.com/vcek/v1/Milan/crl"

	// Create base fake AMD subject
	fakeAmdName := pkix.Name{
		Country: []string{"US"}, Locality: []string{"Santa Clara"}, Province: []string{"CA"},
		Organization: []string{"Advanced Micro Devices"}, OrganizationalUnit: []string{"Engineering"},
	}
	arkName := fakeAmdName
	arkName.CommonName = "ARK-Milan"
	askName := fakeAmdName
	askName.CommonName = "SEV-Milan"
	vcekName := fakeAmdName
	vcekName.CommonName = "SEV-VCEK"

	// 1. Attacker self-signed ARK (RSA-4096, RSASSA-PSS) with forged AMD subject.
	arkKey, _ := rsa.GenerateKey(crand.Reader, 4096)
	arkTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: arkName, Issuer: arkName,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		SignatureAlgorithm: x509.SHA384WithRSAPSS, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, CRLDistributionPoints: []string{crl},
	}
	arkDER, _ := x509.CreateCertificate(crand.Reader, arkTmpl, arkTmpl, &arkKey.PublicKey, arkKey)
	ark, _ := x509.ParseCertificate(arkDER)

	// 2. Attacker ASK signed by fake ARK.
	askKey, _ := rsa.GenerateKey(crand.Reader, 4096)
	askTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: askName,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		SignatureAlgorithm: x509.SHA384WithRSAPSS, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, CRLDistributionPoints: []string{crl},
	}
	askDER, _ := x509.CreateCertificate(crand.Reader, askTmpl, ark, &askKey.PublicKey, arkKey)
	ask, _ := x509.ParseCertificate(askDER)

	// 3. Attacker VCEK (ECDSA P-384) with forged KDS extensions, signed by fake ASK.
	vcekKey, _ := ecdsa.GenerateKey(elliptic.P384(), crand.Reader)
	hwid := make([]byte, abi.ChipIDSize)

	// Pre-marshal extension values
	asn1Zero, _ := asn1.Marshal(0)
	asn1Milan, _ := asn1.MarshalWithParams("Milan-B1", "ia5")

	exts := []pkix.Extension{
		{Id: kds.OidStructVersion, Value: asn1Zero},
		{Id: kds.OidProductName1, Value: asn1Milan},
		{Id: kds.OidBlSpl, Value: asn1Zero}, {Id: kds.OidTeeSpl, Value: asn1Zero},
		{Id: kds.OidSnpSpl, Value: asn1Zero}, {Id: kds.OidSpl4, Value: asn1Zero},
		{Id: kds.OidSpl5, Value: asn1Zero}, {Id: kds.OidSpl6, Value: asn1Zero},
		{Id: kds.OidSpl7, Value: asn1Zero}, {Id: kds.OidUcodeSpl, Value: asn1Zero},
		{Id: kds.OidHwid, Value: hwid},
	}
	vcekTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: vcekName,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		SignatureAlgorithm: x509.SHA384WithRSAPSS, ExtraExtensions: exts,
	}
	vcekDER, _ := x509.CreateCertificate(crand.Reader, vcekTmpl, ask, &vcekKey.PublicKey, askKey)

	// 4. Forge a report with arbitrary MEASUREMENT, sign with attacker VCEK key.
	rpt := &spb.Report{
		Version: 2, Policy: abi.SnpPolicyToBytes(abi.SnpPolicy{}), SignatureAlgo: abi.SignEcdsaP384Sha384,
		FamilyId: make([]byte, 16), ImageId: make([]byte, 16), ReportData: make([]byte, 64),
		Measurement: []byte("ATTACKER_CONTROLLED_MEASUREMENT_48_BYTES_PADPADP"),
		HostData:    make([]byte, 32), IdKeyDigest: make([]byte, 48), AuthorKeyDigest: make([]byte, 48),
		ReportId: make([]byte, 32), ReportIdMa: make([]byte, 32), ChipId: hwid,
		Signature: make([]byte, 512),
	}
	raw, _ := abi.ReportToAbiBytes(rpt)

	// Real SHA384 calculation
	digest := sha512.Sum384(abi.SignedComponent(raw))
	r, s, _ := ecdsa.Sign(crand.Reader, vcekKey, digest[:])
	if err := abi.SetSignature(r, s, raw); err != nil {
		t.Fatalf("failed to set signature during test setup: %v", err)
	}
	signed, _ := abi.ReportToProto(raw)

	// 5. Default options + attacker-supplied chain.
	att := &spb.Attestation{
		Report: signed,
		CertificateChain: &spb.CertificateChain{
			ArkCert: arkDER, AskCert: askDER, VcekCert: vcekDER,
		},
	}
	opts := &Options{Now: now, DisableCertFetching: true} // TrustedRoots == nil

	// 6. Assert that the validation strictly fails due to trusted root verification failure
	err := SnpAttestation(att, opts)
	if err == nil {
		t.Fatalf("VULNERABLE: verify.SnpAttestation accepted a fully forged ARK/ASK/VCEK chain")
	}

	expectedErr := "VCEK could not be verified by any trusted roots"
	if !strings.Contains(err.Error(), expectedErr) {
		t.Errorf("Expected attestation to fail with trusted root verification failure, got: %v", err)
	}
}

type recordingCertGetter struct {
	urls   []string
	getter trust.HTTPSGetter
}

func (g *recordingCertGetter) Get(url string) ([]byte, error) {
	g.urls = append(g.urls, url)
	if g.getter != nil {
		return g.getter.Get(url)
	}
	return nil, fmt.Errorf("network disabled")
}

func TestTrustedRootsCertificateFetching(t *testing.T) {
	if !sg.UseDefaultSevGuest() {
		t.Skip("requires test certificates")
	}
	now := time.Now()
	tcs := test.TestCases()
	qp, roots, badRoots, _ := testclient.GetSevQuoteProvider(tcs, &test.DeviceOptions{Now: now}, t)
	for _, key := range []test.KeyChoice{test.KeyChoiceVcek, test.KeyChoiceVlek} {
		keyName := "VCEK"
		if key == test.KeyChoiceVlek {
			keyName = "VLEK"
		}
		var input [64]byte
		found := false
		for _, tc := range tcs {
			if tc.EK == key && tc.WantErr == "" {
				input = tc.Input
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("no test report for signing key %v", key)
		}
		for _, tc := range []struct {
			Name                string
			RemoveAsk           bool
			RemoveArk           bool
			DisableCertFetching bool
			BadRoots            bool
			DefaultRoots        bool
			CheckRevocations    bool
			BadSignature        bool
			WantErr             string
		}{
			{Name: "complete chain"},
			{Name: "missing ASK", RemoveAsk: true},
			{Name: "missing ARK", RemoveArk: true},
			{Name: "missing both", RemoveAsk: true, RemoveArk: true},
			{Name: "fetching disabled", RemoveAsk: true, RemoveArk: true, DisableCertFetching: true},
			{
				Name: "wrong roots", RemoveAsk: true, RemoveArk: true,
				BadRoots: true, WantErr: "could not be verified by any trusted roots",
			},
			{
				Name: "default roots reject test certificates", RemoveAsk: true, RemoveArk: true,
				DefaultRoots: true, WantErr: "could not be verified by any trusted roots",
			},
			{
				Name: "revocation check", RemoveAsk: true, RemoveArk: true,
				CheckRevocations: true, WantErr: "network disabled",
			},
			{
				Name: "bad signature", RemoveAsk: true, RemoveArk: true,
				BadSignature: true, WantErr: "report signature verification error",
			},
		} {
			for name, verify := range snpAttestationFuncs {
				t.Run(fmt.Sprintf("%s/%s/%s", keyName, tc.Name, name), func(t *testing.T) {
					attestation, err := sg.GetQuoteProto(qp, input)
					if err != nil {
						t.Fatalf("GetQuoteProto() = %v", err)
					}
					if tc.RemoveAsk {
						attestation.CertificateChain.AskCert = nil
					}
					if tc.RemoveArk {
						attestation.CertificateChain.ArkCert = nil
					}
					if tc.BadSignature {
						attestation.Report.Signature[0] ^= 1
					}
					getter := &recordingCertGetter{}
					options := &Options{
						TrustedRoots: roots, Now: now, Getter: getter,
						DisableCertFetching: tc.DisableCertFetching,
						CheckRevocations:    tc.CheckRevocations,
					}
					if tc.BadRoots {
						options.TrustedRoots = badRoots
					}
					if tc.DefaultRoots {
						options.TrustedRoots = nil
					}
					if err := verify(attestation, options); !test.Match(err, tc.WantErr) {
						t.Errorf("%s() = %v, want %q", name, err, tc.WantErr)
					}
					var wantURLs []string
					if tc.CheckRevocations {
						wantURLs = roots[test.GetProductLine()][0].ProductCerts.Ask.CRLDistributionPoints
					}
					if diff := cmp.Diff(wantURLs, getter.urls); diff != "" {
						t.Errorf("requested URLs diff (-want +got): %s", diff)
					}
				})
			}
		}
	}
}

func TestAttestationCertificateFetching(t *testing.T) {
	if !sg.UseDefaultSevGuest() {
		t.Skip("requires test certificates")
	}
	now := time.Now()
	qp, roots, _, fakeKDS := testclient.GetSevQuoteProvider(test.TestCases(), &test.DeviceOptions{Now: now}, t)
	for _, tc := range []struct {
		Name        string
		Reconstruct bool
		Offline     bool
		WantErr     string
	}{
		{Name: "missing VCEK"},
		{Name: "missing VCEK offline", Offline: true, WantErr: "could not download VCEK certificate: network disabled"},
		{Name: "reconstruct chain", Reconstruct: true},
		{
			Name: "reconstruct chain offline", Reconstruct: true, Offline: true,
			WantErr: "could not download ASK and ARK certificates: network disabled",
		},
	} {
		t.Run(tc.Name, func(t *testing.T) {
			attestation, err := sg.GetQuoteProto(qp, [64]byte{})
			if err != nil {
				t.Fatal(err)
			}
			getter := &recordingCertGetter{getter: fakeKDS}
			if tc.Offline {
				getter.getter = nil
			}
			options := &Options{TrustedRoots: roots, Now: now, Getter: getter}
			wantChain := attestation.CertificateChain
			productLine := test.GetProductLine()
			report := attestation.Report
			vcekURL := kds.VCEKCertURL(productLine, report.ChipId, kds.DecomposeTCBVersionV0(report.ReportedTcb))
			wantURLs := []string{vcekURL}
			if tc.Reconstruct {
				wantURLs = []string{kds.ProductCertChainURL(abi.VcekReportSigner, productLine)}
				if !tc.Offline {
					wantURLs = append(wantURLs, vcekURL)
				}
				attestation, err = GetAttestationFromReport(report, options)
			} else {
				attestation.CertificateChain = &spb.CertificateChain{}
				options.Product = attestation.Product
				err = SnpAttestation(attestation, options)
			}
			if !test.Match(err, tc.WantErr) {
				t.Fatalf("attestation = %v, error = %v. Want err: %v", attestation, err, tc.WantErr)
			}
			if diff := cmp.Diff(wantURLs, getter.urls); diff != "" {
				t.Errorf("requested URLs diff (-want +got): %s", diff)
			}
			if tc.WantErr != "" {
				return
			}
			if !bytes.Equal(attestation.CertificateChain.VcekCert, wantChain.VcekCert) {
				t.Error("VCEK differs from the original certificate")
			}
			if tc.Reconstruct {
				if !bytes.Equal(attestation.CertificateChain.AskCert, wantChain.AskCert) {
					t.Error("ASK differs from the original certificate")
				}
				if !bytes.Equal(attestation.CertificateChain.ArkCert, wantChain.ArkCert) {
					t.Error("ARK differs from the original certificate")
				}
			}
		})
	}
}

func newTestAttestation(t *testing.T) (*spb.Attestation, map[string][]*trust.AMDRootCerts) {
	t.Helper()
	if !sg.UseDefaultSevGuest() {
		t.Skip("requires test certificates")
	}
	signMu.Do(initSigner)
	qp, roots, _, _ := testclient.GetSevQuoteProvider(test.TestCases(), &test.DeviceOptions{Signer: signer}, t)
	attestation, err := sg.GetQuoteProto(qp, [64]byte{})
	if err != nil {
		t.Fatalf("Setup: GetQuoteProto() failed: %v", err)
	}
	return attestation, roots
}

func TestSnpAttestationNilGetterCompleteChain(t *testing.T) {
	attestation, roots := newTestAttestation(t)
	options := &Options{TrustedRoots: roots, Now: time.Now(), Product: attestation.Product}

	if err := SnpAttestation(attestation, options); err != nil {
		t.Errorf("SnpAttestation() = %v, want nil", err)
	}
}

func TestSnpAttestationNilGetterMissingVcek(t *testing.T) {
	attestation, roots := newTestAttestation(t)
	attestation.CertificateChain.VcekCert = nil
	options := &Options{TrustedRoots: roots, Now: time.Now(), Product: attestation.Product}

	if err := SnpAttestation(attestation, options); !errors.Is(err, ErrNoGetter) {
		t.Errorf("SnpAttestation() = %v, want %v", err, ErrNoGetter)
	}
}

func TestGetAttestationFromReportNilGetter(t *testing.T) {
	attestation, roots := newTestAttestation(t)
	options := &Options{TrustedRoots: roots, Now: time.Now(), Product: attestation.Product}

	if _, err := GetAttestationFromReport(attestation.Report, options); !errors.Is(err, ErrNoGetter) {
		t.Errorf("GetAttestationFromReport() = _, %v, want _, %v", err, ErrNoGetter)
	}
}

func TestSnpAttestationNilGetterUncachedCRL(t *testing.T) {
	attestation, roots := newTestAttestation(t)
	options := &Options{
		TrustedRoots:     roots,
		Now:              time.Now(),
		Product:          attestation.Product,
		CheckRevocations: true,
	}

	err := SnpAttestation(attestation, options)
	var crlErr CRLUnavailableErr
	if !errors.Is(err, ErrNoGetter) || errors.As(err, &crlErr) {
		t.Errorf("SnpAttestation() = %v, want %v and not CRLUnavailableErr", err, ErrNoGetter)
	}
}

func TestGetCrlAndCheckRootNilGetterCachedCRL(t *testing.T) {
	signMu.Do(initSigner)
	now := time.Now()
	der, err := x509.CreateRevocationList(crand.Reader, &x509.RevocationList{
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
		Number:             big.NewInt(1),
		ThisUpdate:         now.Add(-time.Hour),
		NextUpdate:         now.Add(time.Hour),
	}, signer.Ark, signer.Keys.Ark)
	if err != nil {
		t.Fatalf("Setup: CreateRevocationList() failed: %v", err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("Setup: ParseRevocationList() failed: %v", err)
	}
	root := trust.AMDRootCertsProduct(test.GetProductLine())
	root.ProductCerts = &trust.ProductCerts{Ark: signer.Ark, Ask: signer.Ask}
	root.CRL = crl

	got, err := GetCrlAndCheckRoot(root, &Options{Now: now})
	if err != nil || got != crl {
		t.Errorf("GetCrlAndCheckRoot() = %v, %v, want the cached CRL and nil", got, err)
	}
}

func TestGetCrlAndCheckRootNilGetterExpiredCRL(t *testing.T) {
	now := time.Now()
	root := trust.AMDRootCertsProduct(test.GetProductLine())
	root.CRL = &x509.RevocationList{NextUpdate: now.Add(-time.Hour)}

	if _, err := GetCrlAndCheckRoot(root, &Options{Now: now}); !errors.Is(err, ErrNoGetter) {
		t.Errorf("GetCrlAndCheckRoot() = _, %v, want _, %v", err, ErrNoGetter)
	}
}

func TestRootOfTrustToOptionsGetter(t *testing.T) {
	opts, err := RootOfTrustToOptions(&cpb.RootOfTrust{})
	if err != nil {
		t.Fatalf("RootOfTrustToOptions() failed: %v", err)
	}
	if opts.Getter == nil {
		t.Errorf("RootOfTrustToOptions().Getter = nil, want non-nil")
	}
}

func TestRootOfTrustToOptionsDisallowNetwork(t *testing.T) {
	opts, err := RootOfTrustToOptions(&cpb.RootOfTrust{DisallowNetwork: true})
	if err != nil {
		t.Fatalf("RootOfTrustToOptions() failed: %v", err)
	}
	if opts.Getter != nil {
		t.Errorf("RootOfTrustToOptions(&RootOfTrust{DisallowNetwork: true}).Getter = %v, want nil", opts.Getter)
	}
}

// FuzzSnpAttestation mutates an extended report: a raw attestation report followed by a
// certificate table. ReportCertsToProto splits the input, and SnpAttestation checks the
// certificate chain and the report signature. The report in both seeds is signed by AMD, so both
// seeds pass and mutated inputs reach the reject paths.
func FuzzSnpAttestation(f *testing.F) {
	vcek, err := x509.ParseCertificate(testdata.VcekBytes)
	if err != nil {
		f.Fatalf("ParseCertificate(VcekBytes) failed: %v", err)
	}
	report, err := abi.ReportToProto(testdata.AttestationBytes)
	if err != nil {
		f.Fatalf("ReportToProto(AttestationBytes) failed: %v", err)
	}
	ask, ark, err := kds.ParseProductCertChain(trust.AskArkMilanVcekBytes)
	if err != nil {
		f.Fatalf("ParseProductCertChain(AskArkMilanVcekBytes) failed: %v", err)
	}
	// The seed with an empty certificate table makes SnpAttestation fetch the VCEK from KDS. The
	// getter returns testdata.VcekBytes for that URL and a 404 error for every other URL.
	// The report in both seeds is version 2, which has no CPUID family/model/stepping field.
	// SnpAttestation requests the Milan URL when no product is set.
	getter := test.SimpleGetter(map[string][]byte{
		kds.VCEKCertURL("Milan", report.GetChipId(), kds.DecomposeTCBVersionV0(report.GetReportedTcb())): testdata.VcekBytes,
	})
	// A fixed time inside the VCEK validity period keeps results the same after the VCEK expires.
	now := vcek.NotBefore.Add(24 * time.Hour)
	certTable := (&abi.CertTable{Entries: []abi.CertTableEntry{
		{GUID: uuid.MustParse(abi.ArkGUID), RawCert: ark},
		{GUID: uuid.MustParse(abi.AskGUID), RawCert: ask},
		{GUID: uuid.MustParse(abi.VcekGUID), RawCert: testdata.VcekBytes},
	}}).Marshal()
	emptyTable := (&abi.CertTable{}).Marshal()
	f.Add(append(append([]byte{}, testdata.AttestationBytes...), certTable...))
	f.Add(append(append([]byte{}, testdata.AttestationBytes...), emptyTable...))
	options := &Options{Getter: getter, Now: now}

	f.Fuzz(func(_ *testing.T, data []byte) {
		attestation, err := abi.ReportCertsToProto(data)
		if err != nil {
			return
		}
		_ = SnpAttestation(attestation, options)
	})
}

func TestGetCrlAndCheckRootZeroNowExpiredCRL(t *testing.T) {
	root := trust.AMDRootCertsProduct(test.GetProductLine())
	root.CRL = &x509.RevocationList{NextUpdate: time.Now().Add(-time.Hour)}

	if _, err := GetCrlAndCheckRoot(root, &Options{}); !errors.Is(err, ErrNoGetter) {
		t.Errorf("GetCrlAndCheckRoot() = _, %v, want _, %v", err, ErrNoGetter)
	}
}

func TestSnpAttestationContextRevocation(t *testing.T) {
	attestation, roots := newTestAttestation(t)
	now := time.Now()
	crl, err := x509.CreateRevocationList(crand.Reader, &x509.RevocationList{
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
		Number:             big.NewInt(1),
		ThisUpdate:         now.Add(-time.Hour),
		NextUpdate:         now.Add(time.Hour),
	}, signer.Ark, signer.Keys.Ark)
	if err != nil {
		t.Fatalf("Setup: CreateRevocationList() failed: %v", err)
	}
	getter := test.SimpleGetter(map[string][]byte{
		signer.Ask.CRLDistributionPoints[0]: crl,
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	options := &Options{
		TrustedRoots:     roots,
		Now:              now,
		Product:          attestation.Product,
		CheckRevocations: true,
		Getter:           getter,
	}

	if err := SnpAttestationContext(ctx, attestation, options); !test.Match(err, context.Canceled.Error()) {
		t.Errorf("SnpAttestationContext() = %v, want error containing %q", err, context.Canceled.Error())
	}
}

func TestExpectedProduct(t *testing.T) {
	milan := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN}
	milanB1 := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(1)}

	tests := []struct {
		name       string
		want       *spb.SevProduct
		reported   *spb.SevProduct
		workaround bool
		wantResult *spb.SevProduct
	}{
		{name: "BothNil"},
		{name: "WantNil", reported: milanB1, wantResult: milanB1},
		{name: "WantNilWorkaround", reported: milanB1, workaround: true, wantResult: milan},
		{name: "ReportedNil", want: milan, wantResult: milan},
		{name: "WantWithoutStepping", want: milan, reported: milanB1, wantResult: milanB1},
		{name: "WantWithoutSteppingWorkaround", want: milan, reported: milanB1, workaround: true, wantResult: milan},
		{name: "ReportedWithoutStepping", want: milanB1, reported: milan, wantResult: milanB1},
		{name: "MatchingProduct", want: milanB1, reported: milanB1, wantResult: milanB1},
	}

	origWorkaround := *workaroundStepping
	t.Cleanup(func() { *workaroundStepping = origWorkaround })

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			*workaroundStepping = tc.workaround
			want := proto.Clone(tc.want).(*spb.SevProduct)
			reported := proto.Clone(tc.reported).(*spb.SevProduct)

			got, err := expectedProduct(want, reported)
			if err != nil {
				t.Fatalf("expectedProduct(%v, %v) = %v, %v, want nil error", tc.want, tc.reported, got, err)
			}
			if !proto.Equal(got, tc.wantResult) {
				t.Errorf("expectedProduct(%v, %v) = %v, want %v", tc.want, tc.reported, got, tc.wantResult)
			}
			if !proto.Equal(want, tc.want) {
				t.Errorf("expectedProduct() mutated want to %v, want %v", want, tc.want)
			}
			if !proto.Equal(reported, tc.reported) {
				t.Errorf("expectedProduct() mutated reported to %v, want %v", reported, tc.reported)
			}
		})
	}
}

func TestExpectedProductErrors(t *testing.T) {
	milanB0 := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(0)}
	milanB1 := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(1)}
	genoa := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_GENOA}

	tests := []struct {
		name       string
		want       *spb.SevProduct
		reported   *spb.SevProduct
		workaround bool
		wantErr    string
	}{
		{
			name:     "NameMismatch",
			want:     genoa,
			reported: milanB1,
			wantErr:  "expected product name",
		},
		{
			name:     "SteppingMismatch",
			want:     milanB0,
			reported: milanB1,
			wantErr:  "expected product stepping 0, got 1",
		},
		{
			name:       "SteppingMismatchWorkaround",
			want:       milanB0,
			reported:   milanB1,
			workaround: true,
			wantErr:    "expected product stepping 0, got 1",
		},
	}

	origWorkaround := *workaroundStepping
	t.Cleanup(func() { *workaroundStepping = origWorkaround })

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			*workaroundStepping = tc.workaround
			want := proto.Clone(tc.want).(*spb.SevProduct)
			reported := proto.Clone(tc.reported).(*spb.SevProduct)

			got, err := expectedProduct(want, reported)
			if got != nil || !test.Match(err, tc.wantErr) {
				t.Errorf("expectedProduct(%v, %v) = %v, %v, want nil and error containing %q", tc.want, tc.reported, got, err, tc.wantErr)
			}
			if !proto.Equal(want, tc.want) {
				t.Errorf("expectedProduct() mutated want to %v, want %v", want, tc.want)
			}
			if !proto.Equal(reported, tc.reported) {
				t.Errorf("expectedProduct() mutated reported to %v, want %v", reported, tc.reported)
			}
		})
	}
}

func newMilanB0AttestationWithoutProduct(t *testing.T) (*spb.Attestation, map[string][]*trust.AMDRootCerts) {
	t.Helper()
	if !sg.UseDefaultSevGuest() {
		t.Skip("requires test certificates")
	}
	signerMilanB0, err := test.DefaultTestOnlyCertChain("Milan-B0", time.Now())
	if err != nil {
		t.Fatalf("Setup: DefaultTestOnlyCertChain() failed: %v", err)
	}
	qp, roots, _, _ := testclient.GetSevQuoteProvider(test.TestCases(), &test.DeviceOptions{Now: time.Now(), Signer: signerMilanB0}, t)
	attestation, err := sg.GetQuoteProto(qp, [64]byte{})
	if err != nil {
		t.Fatalf("Setup: GetQuoteProto() failed: %v", err)
	}
	attestation.Product = nil
	delete(attestation.GetCertificateChain().GetExtras(), abi.ExtraPlatformInfoGUID)
	return attestation, roots
}

func TestSnpAttestationProductValid(t *testing.T) {
	baseAttestation, roots := newMilanB0AttestationWithoutProduct(t)
	milan := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN}
	milanB0 := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(0)}

	tests := []struct {
		name     string
		reported *spb.SevProduct
		option   *spb.SevProduct
	}{
		{name: "NoProduct"},
		{name: "OptionMatchesVCEK", option: milanB0},
		{name: "ReportedMatchesVCEK", reported: milanB0},
		{name: "OptionWithoutStepping", reported: milanB0, option: milan},
	}

	for _, disableFetching := range []bool{false, true} {
		for _, tc := range tests {
			t.Run(fmt.Sprintf("DisableCertFetching=%t/%s", disableFetching, tc.name), func(t *testing.T) {
				attestation := proto.Clone(baseAttestation).(*spb.Attestation)
				attestation.Product = proto.Clone(tc.reported).(*spb.SevProduct)
				options := &Options{
					TrustedRoots:        roots,
					Now:                 time.Now(),
					DisableCertFetching: disableFetching,
					Product:             proto.Clone(tc.option).(*spb.SevProduct),
				}

				if err := SnpAttestation(attestation, options); err != nil {
					t.Fatalf("first SnpAttestation() = %v, want nil", err)
				}
				if err := SnpAttestation(attestation, options); err != nil {
					t.Errorf("second SnpAttestation() = %v, want nil", err)
				}
				if !proto.Equal(options.Product, tc.option) {
					t.Errorf("SnpAttestation() mutated options.Product to %v, want %v", options.Product, tc.option)
				}
				if got := getProduct(attestation); !proto.Equal(got, tc.reported) {
					t.Errorf("SnpAttestation() mutated attestation product to %v, want %v", got, tc.reported)
				}
			})
		}
	}
}

func TestSnpAttestationProductMismatch(t *testing.T) {
	baseAttestation, roots := newMilanB0AttestationWithoutProduct(t)
	milanB0 := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(0)}
	milanB1 := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(1)}
	genoa := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_GENOA}

	tests := []struct {
		name     string
		reported *spb.SevProduct
		option   *spb.SevProduct
		wantErr  string
	}{
		{
			name:    "OptionMismatchWithVCEK",
			option:  milanB1,
			wantErr: "0x0 is not 0x1",
		},
		{
			name:     "ReportedMismatchWithVCEK",
			reported: milanB1,
			wantErr:  "0x0 is not 0x1",
		},
		{
			name:     "OptionsNameMismatch",
			reported: milanB0,
			option:   genoa,
			wantErr:  "expected product name",
		},
		{
			name:     "OptionsSteppingMismatch",
			reported: milanB1,
			option:   milanB0,
			wantErr:  "expected product stepping 0, got 1",
		},
	}

	for _, disableFetching := range []bool{false, true} {
		for _, tc := range tests {
			t.Run(fmt.Sprintf("DisableCertFetching=%t/%s", disableFetching, tc.name), func(t *testing.T) {
				attestation := proto.Clone(baseAttestation).(*spb.Attestation)
				attestation.Product = proto.Clone(tc.reported).(*spb.SevProduct)
				options := &Options{
					TrustedRoots:        roots,
					Now:                 time.Now(),
					DisableCertFetching: disableFetching,
					Product:             proto.Clone(tc.option).(*spb.SevProduct),
				}

				if err := SnpAttestation(attestation, options); !test.Match(err, tc.wantErr) {
					t.Errorf("SnpAttestation() = %v, want error containing %q", err, tc.wantErr)
				}
				if !proto.Equal(options.Product, tc.option) {
					t.Errorf("SnpAttestation() mutated options.Product to %v, want %v", options.Product, tc.option)
				}
				if got := getProduct(attestation); !proto.Equal(got, tc.reported) {
					t.Errorf("SnpAttestation() mutated attestation product to %v, want %v", got, tc.reported)
				}
			})
		}
	}
}

func TestGetAttestationFromReportSkipsProductCheck(t *testing.T) {
	if !sg.UseDefaultSevGuest() {
		t.Skip("requires test certificates")
	}
	now := time.Now()
	signerMilanB0, err := test.DefaultTestOnlyCertChain("Milan-B0", now)
	if err != nil {
		t.Fatalf("Setup: DefaultTestOnlyCertChain() failed: %v", err)
	}
	qp, roots, _, fakeKDS := testclient.GetSevQuoteProvider(test.TestCases(), &test.DeviceOptions{Now: now, Signer: signerMilanB0}, t)
	base, err := sg.GetQuoteProto(qp, [64]byte{})
	if err != nil {
		t.Fatalf("Setup: GetQuoteProto() failed: %v", err)
	}
	milanB0 := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(0)}
	milanB1 := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN, MachineStepping: wrapperspb.UInt32(1)}
	options := &Options{
		TrustedRoots: roots,
		Now:          now,
		Getter:       fakeKDS,
		Product:      proto.Clone(milanB1).(*spb.SevProduct),
	}

	attestation, err := GetAttestationFromReport(base.Report, options)
	if err != nil {
		t.Fatalf("GetAttestationFromReport() = %v, %v, want nil error", attestation, err)
	}
	if !proto.Equal(options.Product, milanB1) {
		t.Errorf("GetAttestationFromReport() mutated options.Product to %v, want %v", options.Product, milanB1)
	}
	if got := getProduct(attestation); !proto.Equal(got, milanB0) {
		t.Errorf("getProduct(attestation) = %v, want %v", got, milanB0)
	}
	if err := SnpAttestation(attestation, options); !test.Match(err, "expected product stepping 1, got 0") {
		t.Errorf("SnpAttestation() = %v, want error containing %q", err, "expected product stepping 1, got 0")
	}
}
