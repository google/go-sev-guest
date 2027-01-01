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

package kds

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/url"
	"strings"
	"testing"
	"testing/quick"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-sev-guest/abi"
	pb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify/testdata"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestProductCertChainURL(t *testing.T) {
	got := ProductCertChainURL(abi.VcekReportSigner, "Milan")
	want := "https://kdsintf.amd.com/vcek/v1/Milan/cert_chain"
	if got != want {
		t.Errorf("ProductCertChainURL(\"Milan\") = %q, want %q", got, want)
	}
}

func TestVCEKCertURL(t *testing.T) {
	hwid := make([]byte, abi.ChipIDSize)
	hwid[0] = 0xfe
	hwid[abi.ChipIDSize-1] = 0xc0
	tcb := TCBVersionV0{}
	got, err := VCEKCertURL("Milan", hwid, tcb)
	if err != nil {
		t.Fatalf("VCEKCertURL(%q, %x, %v) failed: %v", "Milan", hwid, tcb, err)
	}
	want := "https://kdsintf.amd.com/vcek/v1/Milan/fe0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c0?blSPL=0&snpSPL=0&teeSPL=0&ucodeSPL=0"
	if got != want {
		t.Errorf("VCEKCertURL(%q, %x, %v) = %q, want %q", "Milan", hwid, tcb, got, want)
	}
}

func TestParseProductBaseURL(t *testing.T) {
	tcs := []struct {
		name        string
		url         string
		wantProduct string
		wantURL     *url.URL
		wantErr     string
	}{
		{
			name:        "happy path",
			url:         ProductCertChainURL(abi.VcekReportSigner, "Milan"),
			wantProduct: "Milan",
			wantURL: &url.URL{
				Scheme: "https",
				Host:   "kdsintf.amd.com",
				Path:   "cert_chain", // The vcek/v1/Milan part is expected to be trimmed.
			},
		},
		{
			name:    "bad host",
			url:     "https://fakekds.com/vcek/v1/Milan/cert_chain",
			wantErr: "unexpected AMD KDS URL host \"fakekds.com\", want \"kdsintf.amd.com\"",
		},
		{
			name:    "bad scheme",
			url:     "http://kdsintf.amd.com/vcek/v1/Milan/cert_chain",
			wantErr: "unexpected AMD KDS URL scheme \"http\", want \"https\"",
		},
		{
			name:    "bad path",
			url:     "https://kdsintf.amd.com/vcek/v2/Milan/cert_chain",
			wantErr: "unexpected AMD KDS URL path \"/vcek/v2/Milan/cert_chain\", want prefix \"/vcek/v1/\"",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := parseBaseProductURL(tc.url)
			if (err == nil && tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("parseBaseProductURL(%q) = _, _, %v, want %q", tc.url, err, tc.wantErr)
			}
			if err == nil {
				if diff := cmp.Diff(parsed.simpleURL, tc.wantURL); diff != "" {
					t.Errorf("parseBaseProductURL(%q) returned unexpected diff (-want +got):\n%s", tc.url, diff)
				}
				if parsed.productLine != tc.wantProduct {
					t.Errorf("parseBaseProductURL(%q) = %q, _, _ want %q", tc.url, parsed.productLine, tc.wantProduct)
				}
			}
		})
	}
}

func TestParseProductCertChainURL(t *testing.T) {
	tests := []struct {
		key     abi.ReportSigner
		product string
		wantKey CertFunction
	}{
		{
			key:     abi.VcekReportSigner,
			product: "Milan",
			wantKey: VcekCertFunction,
		},
		{
			key:     abi.VlekReportSigner,
			product: "Milan",
			wantKey: VlekCertFunction,
		},
	}
	for _, tc := range tests {
		url := ProductCertChainURL(tc.key, tc.product)
		got, key, err := ParseProductCertChainURL(url)
		if err != nil {
			t.Fatalf("ParseProductCertChainURL(%q) = _, _, %v, want nil", tc.product, err)
		}
		if got != tc.product || key != tc.wantKey {
			t.Errorf("ProductCertChainURL(%q) = %q, %v, nil want %q, %v", url, got, key, tc.product, tc.wantKey)
		}
	}
}

func TestParseVCEKCertURL(t *testing.T) {
	hwid := make([]byte, abi.ChipIDSize)
	hwidhex := hex.EncodeToString(hwid)
	tcs := []struct {
		name    string
		url     string
		want    VCEKCert
		wantErr string
	}{
		{
			name: "happy path",
			url:  "https://kdsintf.amd.com/vcek/v1/Milan/00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000?blSPL=0&snpSPL=0&teeSPL=0&ucodeSPL=0",
			want: func() VCEKCert {
				c := VCEKCertProduct("Milan")
				c.HWID = hwid
				c.TCB = TCBVersionV0{}
				return c
			}(),
		},
		{
			name:    "bad query format",
			url:     fmt.Sprintf("https://kdsintf.amd.com/vcek/v1/Milan/%s?ha;ha", hwidhex),
			wantErr: "invalid AMD KDS URL query \"ha;ha\": invalid semicolon separator in query",
		},
		{
			name:    "bad query key",
			url:     fmt.Sprintf("https://kdsintf.amd.com/vcek/v1/Milan/%s?fakespl=4", hwidhex),
			wantErr: "unexpected KDS TCB version URL argument \"fakespl\"",
		},
		{
			name:    "bad query argument numerical",
			url:     fmt.Sprintf("https://kdsintf.amd.com/vcek/v1/Milan/%s?blSPL=-4", hwidhex),
			wantErr: "invalid KDS TCB version URL argument value \"-4\", want a value 0-127",
		},
		{
			name:    "bad query argument numerical",
			url:     fmt.Sprintf("https://kdsintf.amd.com/vcek/v1/Milan/%s?blSPL=alpha", hwidhex),
			wantErr: "invalid KDS TCB version URL argument value \"alpha\", want a value 0-127",
		},
		{
			name:    "query argument exceeds 127 for blSPL",
			url:     fmt.Sprintf("https://kdsintf.amd.com/vcek/v1/Milan/%s?blSPL=128", hwidhex),
			wantErr: "invalid KDS TCB version URL argument value \"128\", want a value 0-127",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseVCEKCertURL(tc.url)
			if (err == nil && tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("ParseVCEKCertURL(%q) = _, %v, want %q", tc.url, err, tc.wantErr)
			}
			if err == nil {
				if diff := cmp.Diff(got, tc.want); diff != "" {
					t.Errorf("ParseVCEKCertURL(%q) returned unexpected diff (-want +got):\n%s", tc.url, diff)
				}
			}
		})
	}
}

func TestProductName(t *testing.T) {
	tcs := []struct {
		name  string
		input *pb.SevProduct
		want  string
	}{
		{
			name: "nil",
			want: "Milan-B1",
		},
		{
			name: "unknown",
			input: &pb.SevProduct{
				MachineStepping: &wrapperspb.UInt32Value{Value: 0x1A},
			},
			want: "badstepping",
		},
		{
			name: "Milan-B0",
			input: &pb.SevProduct{
				Name: pb.SevProduct_SEV_PRODUCT_MILAN,
			},
			want: "UnknownStepping",
		},
		{
			name: "Milan-B0",
			input: &pb.SevProduct{
				Name:            pb.SevProduct_SEV_PRODUCT_MILAN,
				MachineStepping: &wrapperspb.UInt32Value{Value: 0},
			},
			want: "Milan-B0",
		},
		{
			name: "Genoa-FF",
			input: &pb.SevProduct{
				Name:            pb.SevProduct_SEV_PRODUCT_GENOA,
				MachineStepping: &wrapperspb.UInt32Value{Value: 0xff},
			},
			want: "badstepping",
		},
		{
			name: "unknown milan stepping",
			input: &pb.SevProduct{
				Name:            pb.SevProduct_SEV_PRODUCT_MILAN,
				MachineStepping: &wrapperspb.UInt32Value{Value: 15},
			},
			want: "unmappedMilanStepping",
		},
		{
			name: "unknown genoa stepping",
			input: &pb.SevProduct{
				Name:            pb.SevProduct_SEV_PRODUCT_GENOA,
				MachineStepping: &wrapperspb.UInt32Value{Value: 15},
			},
			want: "unmappedGenoaStepping",
		},
		{
			name: "unknown",
			input: &pb.SevProduct{
				Name:            pb.SevProduct_SEV_PRODUCT_UNKNOWN,
				MachineStepping: &wrapperspb.UInt32Value{Value: 15},
			},
			want: "Unknown",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := ProductName(tc.input); got != tc.want {
				t.Errorf("ProductName(%v) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestParseProductName(t *testing.T) {
	tcs := []struct {
		name    string
		input   string
		key     abi.ReportSigner
		want    *pb.SevProduct
		wantErr string
	}{
		{
			name:    "empty",
			wantErr: "unknown product name",
		},
		{
			name:    "Too big",
			input:   "Milan-100",
			wantErr: "unknown product name",
		},
		{
			name:  "happy path Genoa",
			input: "Genoa-B1",
			want: &pb.SevProduct{
				Name:            pb.SevProduct_SEV_PRODUCT_GENOA,
				MachineStepping: &wrapperspb.UInt32Value{Value: 1},
			},
		},
		{
			name:    "bad revision Milan",
			input:   "Milan-A1",
			wantErr: "unknown product name",
		},
		{
			name:  "vlek products have no stepping",
			input: "Genoa",
			key:   abi.VlekReportSigner,
			want: &pb.SevProduct{
				Name: pb.SevProduct_SEV_PRODUCT_GENOA,
			},
		},
		{
			name:    "Unhandled report signer",
			input:   "ignored",
			key:     abi.NoneReportSigner,
			wantErr: "internal: unhandled reportSigner",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseProductName(tc.input, tc.key)
			if (err == nil && tc.wantErr != "") || (err != nil && (tc.wantErr == "" || !strings.Contains(err.Error(), tc.wantErr))) {
				t.Fatalf("ParseProductName(%v) errored unexpectedly: %v, want %q", tc.input, err, tc.wantErr)
			}
			if tc.wantErr == "" {
				if diff := cmp.Diff(got, tc.want, protocmp.Transform()); diff != "" {
					t.Fatalf("ParseProductName(%v) = %v, want %v\nDiff: %s", tc.input, got, tc.want, diff)
				}
			}
		})
	}
}

func TestTCBVersionV0(t *testing.T) {
	tcb := TCBVersionV0{
		BlSpl:    1,
		TeeSpl:   2,
		Spl4:     3,
		Spl5:     4,
		Spl6:     5,
		Spl7:     6,
		SnpSpl:   7,
		UcodeSpl: 8,
	}
	if tcb.BlSpl != 1 || tcb.TeeSpl != 2 || tcb.Spl4 != 3 || tcb.Spl5 != 4 ||
		tcb.Spl6 != 5 || tcb.Spl7 != 6 || tcb.SnpSpl != 7 || tcb.UcodeSpl != 8 {
		t.Errorf("TCBVersionV0 fields failed: got bl=%d tee=%d spl4=%d spl5=%d spl6=%d spl7=%d snp=%d ucode=%d",
			tcb.BlSpl, tcb.TeeSpl, tcb.Spl4, tcb.Spl5, tcb.Spl6, tcb.Spl7, tcb.SnpSpl, tcb.UcodeSpl)
	}
	if tcb.StructVersion() != 0 {
		t.Errorf("StructVersion() = %d, want 0", tcb.StructVersion())
	}

	raw := tcb.Uint64()
	decomposed := DecomposeTCBVersionV0(raw)
	if decomposed != tcb {
		t.Errorf("DecomposeTCBVersionV0(0x%x) = %+v, want %+v", raw, decomposed, tcb)
	}

	vals := tcb.Values()
	parsed, err := ParseTCBVersionV0(vals)
	if err != nil {
		t.Fatalf("ParseTCBVersionV0(%v) failed: %v", vals, err)
	}
	if parsed != (TCBVersionV0{BlSpl: 1, TeeSpl: 2, SnpSpl: 7, UcodeSpl: 8}) {
		t.Errorf("ParseTCBVersionV0(%v) = %+v, want %+v", vals, parsed, tcb)
	}

	// Component-wise LE tests across all 8 fields.
	base := TCBVersionV0{
		BlSpl:    10,
		TeeSpl:   10,
		Spl4:     10,
		Spl5:     10,
		Spl6:     10,
		Spl7:     10,
		SnpSpl:   10,
		UcodeSpl: 10,
	}
	if !base.LE(base) {
		t.Errorf("expected base.LE(base) to be true")
	}

	higherFields := []struct {
		name string
		tcb  TCBVersionV0
	}{
		{"BlSpl", TCBVersionV0{BlSpl: 11, TeeSpl: 10, Spl4: 10, Spl5: 10, Spl6: 10, Spl7: 10, SnpSpl: 10, UcodeSpl: 10}},
		{"TeeSpl", TCBVersionV0{BlSpl: 10, TeeSpl: 11, Spl4: 10, Spl5: 10, Spl6: 10, Spl7: 10, SnpSpl: 10, UcodeSpl: 10}},
		{"Spl4", TCBVersionV0{BlSpl: 10, TeeSpl: 10, Spl4: 11, Spl5: 10, Spl6: 10, Spl7: 10, SnpSpl: 10, UcodeSpl: 10}},
		{"Spl5", TCBVersionV0{BlSpl: 10, TeeSpl: 10, Spl4: 10, Spl5: 11, Spl6: 10, Spl7: 10, SnpSpl: 10, UcodeSpl: 10}},
		{"Spl6", TCBVersionV0{BlSpl: 10, TeeSpl: 10, Spl4: 10, Spl5: 10, Spl6: 11, Spl7: 10, SnpSpl: 10, UcodeSpl: 10}},
		{"Spl7", TCBVersionV0{BlSpl: 10, TeeSpl: 10, Spl4: 10, Spl5: 10, Spl6: 10, Spl7: 11, SnpSpl: 10, UcodeSpl: 10}},
		{"SnpSpl", TCBVersionV0{BlSpl: 10, TeeSpl: 10, Spl4: 10, Spl5: 10, Spl6: 10, Spl7: 10, SnpSpl: 11, UcodeSpl: 10}},
		{"UcodeSpl", TCBVersionV0{BlSpl: 10, TeeSpl: 10, Spl4: 10, Spl5: 10, Spl6: 10, Spl7: 10, SnpSpl: 10, UcodeSpl: 11}},
	}
	for _, tc := range higherFields {
		if !base.LE(tc.tcb) {
			t.Errorf("expected base.LE(higher for %s) to be true", tc.name)
		}
		if tc.tcb.LE(base) {
			t.Errorf("expected higher.LE(base for %s) to be false", tc.name)
		}
	}
}

func TestTCBVersionV1_StructVersion(t *testing.T) {
	tcb := TCBVersionV1{}
	if got, want := tcb.StructVersion(), uint8(1); got != want {
		t.Errorf("StructVersion() = %d, want %d", got, want)
	}
}

func TestTCBVersionV1_Uint64DecomposeRoundtrip(t *testing.T) {
	tcb := TCBVersionV1{
		FmcSpl:   1,
		BlSpl:    2,
		TeeSpl:   3,
		SnpSpl:   4,
		Spl5:     5,
		Spl6:     6,
		Spl7:     7,
		UcodeSpl: 8,
	}
	wantRaw := uint64(0x0807060504030201)
	if got := tcb.Uint64(); got != wantRaw {
		t.Errorf("Uint64() = 0x%016x, want 0x%016x", got, wantRaw)
	}
	gotDecomp := DecomposeTCBVersionV1(wantRaw)
	if diff := cmp.Diff(tcb, gotDecomp); diff != "" {
		t.Errorf("DecomposeTCBVersionV1(0x%x) mismatch (-want +got):\n%s", wantRaw, diff)
	}
}

func TestTCBVersionV1_ValuesParseRoundtrip(t *testing.T) {
	tcb := TCBVersionV1{
		FmcSpl:   1,
		BlSpl:    2,
		TeeSpl:   3,
		SnpSpl:   4,
		Spl5:     5,
		Spl6:     6,
		Spl7:     7,
		UcodeSpl: 8,
	}
	vals := tcb.Values()
	parsed, err := ParseTCBVersionV1(vals)
	if err != nil {
		t.Fatalf("ParseTCBVersionV1(%v) failed: %v", vals, err)
	}
	wantParsed := TCBVersionV1{
		FmcSpl:   1,
		BlSpl:    2,
		TeeSpl:   3,
		SnpSpl:   4,
		UcodeSpl: 8,
	}
	if diff := cmp.Diff(wantParsed, parsed); diff != "" {
		t.Errorf("ParseTCBVersionV1 mismatch (-want +got):\n%s", diff)
	}
}

func TestTCBVersionV1_LE_ComponentWise(t *testing.T) {
	base := TCBVersionV1{
		FmcSpl:   10,
		BlSpl:    10,
		TeeSpl:   10,
		SnpSpl:   10,
		Spl5:     10,
		Spl6:     10,
		Spl7:     10,
		UcodeSpl: 10,
	}
	if !base.LE(base) {
		t.Errorf("expected base.LE(base) to be true")
	}
	higher := []struct {
		name string
		tcb  TCBVersionV1
	}{
		{
			name: "FmcSpl",
			tcb: TCBVersionV1{
				FmcSpl:   11,
				BlSpl:    10,
				TeeSpl:   10,
				SnpSpl:   10,
				Spl5:     10,
				Spl6:     10,
				Spl7:     10,
				UcodeSpl: 10,
			},
		},
		{
			name: "BlSpl",
			tcb: TCBVersionV1{
				FmcSpl:   10,
				BlSpl:    11,
				TeeSpl:   10,
				SnpSpl:   10,
				Spl5:     10,
				Spl6:     10,
				Spl7:     10,
				UcodeSpl: 10,
			},
		},
		{
			name: "TeeSpl",
			tcb: TCBVersionV1{
				FmcSpl:   10,
				BlSpl:    10,
				TeeSpl:   11,
				SnpSpl:   10,
				Spl5:     10,
				Spl6:     10,
				Spl7:     10,
				UcodeSpl: 10,
			},
		},
		{
			name: "SnpSpl",
			tcb: TCBVersionV1{
				FmcSpl:   10,
				BlSpl:    10,
				TeeSpl:   10,
				SnpSpl:   11,
				Spl5:     10,
				Spl6:     10,
				Spl7:     10,
				UcodeSpl: 10,
			},
		},
		{
			name: "Spl5",
			tcb: TCBVersionV1{
				FmcSpl:   10,
				BlSpl:    10,
				TeeSpl:   10,
				SnpSpl:   10,
				Spl5:     11,
				Spl6:     10,
				Spl7:     10,
				UcodeSpl: 10,
			},
		},
		{
			name: "Spl6",
			tcb: TCBVersionV1{
				FmcSpl:   10,
				BlSpl:    10,
				TeeSpl:   10,
				SnpSpl:   10,
				Spl5:     10,
				Spl6:     11,
				Spl7:     10,
				UcodeSpl: 10,
			},
		},
		{
			name: "Spl7",
			tcb: TCBVersionV1{
				FmcSpl:   10,
				BlSpl:    10,
				TeeSpl:   10,
				SnpSpl:   10,
				Spl5:     10,
				Spl6:     10,
				Spl7:     11,
				UcodeSpl: 10,
			},
		},
		{
			name: "UcodeSpl",
			tcb: TCBVersionV1{
				FmcSpl:   10,
				BlSpl:    10,
				TeeSpl:   10,
				SnpSpl:   10,
				Spl5:     10,
				Spl6:     10,
				Spl7:     10,
				UcodeSpl: 11,
			},
		},
	}
	for _, tc := range higher {
		if !base.LE(tc.tcb) {
			t.Errorf("expected base.LE(higher for %s) to be true", tc.name)
		}
		if tc.tcb.LE(base) {
			t.Errorf("expected higher.LE(base for %s) to be false", tc.name)
		}
	}
}

func TestTCBVersionV1_LE_CrossVersionRejection(t *testing.T) {
	// Verify type assertion failure in LE: zero receiver must return false against maximal foreign TCB.
	zeroV1 := TCBVersionV1{}
	maxV0 := TCBVersionV0{
		BlSpl:    255,
		TeeSpl:   255,
		Spl4:     255,
		Spl5:     255,
		Spl6:     255,
		Spl7:     255,
		SnpSpl:   255,
		UcodeSpl: 255,
	}
	if zeroV1.LE(maxV0) {
		t.Errorf("expected zeroV1.LE(maxV0) to be false due to type assertion failure")
	}
	zeroV0 := TCBVersionV0{}
	maxV1 := TCBVersionV1{
		FmcSpl:   255,
		BlSpl:    255,
		TeeSpl:   255,
		SnpSpl:   255,
		Spl5:     255,
		Spl6:     255,
		Spl7:     255,
		UcodeSpl: 255,
	}
	if zeroV0.LE(maxV1) {
		t.Errorf("expected zeroV0.LE(maxV1) to be false due to type assertion failure")
	}
}

func TestTCBVersionV1_String(t *testing.T) {
	tcb := TCBVersionV1{
		FmcSpl:   1,
		BlSpl:    2,
		TeeSpl:   3,
		SnpSpl:   4,
		Spl5:     5,
		Spl6:     6,
		Spl7:     7,
		UcodeSpl: 8,
	}
	wantString := "{FmcSpl:1 BlSpl:2 TeeSpl:3 SnpSpl:4 Spl5:5 Spl6:6 Spl7:7 UcodeSpl:8}"
	if got := tcb.String(); got != wantString {
		t.Errorf("String() = %q, want %q", got, wantString)
	}
}

func TestParseTCBVersionV1(t *testing.T) {
	tcs := []struct {
		name   string
		values url.Values
		want   TCBVersionV1
	}{
		{
			name: "max legal boundaries",
			values: url.Values{
				"fmcSPL":   []string{"127"},
				"blSPL":    []string{"127"},
				"teeSPL":   []string{"127"},
				"snpSPL":   []string{"127"},
				"ucodeSPL": []string{"255"},
			},
			want: TCBVersionV1{
				FmcSpl:   127,
				BlSpl:    127,
				TeeSpl:   127,
				SnpSpl:   127,
				UcodeSpl: 255,
			},
		},
		{
			name: "min legal boundaries",
			values: url.Values{
				"fmcSPL":   []string{"0"},
				"blSPL":    []string{"0"},
				"teeSPL":   []string{"0"},
				"snpSPL":   []string{"0"},
				"ucodeSPL": []string{"0"},
			},
			want: TCBVersionV1{},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTCBVersionV1(tc.values)
			if err != nil {
				t.Fatalf("ParseTCBVersionV1(%v) unexpected error: %v", tc.values, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ParseTCBVersionV1(%v) mismatch (-want +got):\n%s", tc.values, diff)
			}
		})
	}
}

// validTCBV1Values returns KDS query parameters that ParseTCBVersionV1 accepts.
func validTCBV1Values() url.Values {
	return TCBVersionV1{FmcSpl: 1, BlSpl: 2, TeeSpl: 3, SnpSpl: 4, UcodeSpl: 5}.Values()
}

func TestParseTCBVersionV1_Errors(t *testing.T) {
	tcs := []struct {
		name    string
		modify  func(url.Values)
		wantErr string
	}{
		{
			name:    "fmcSPL exceeds 127",
			modify:  func(v url.Values) { v.Set("fmcSPL", "128") },
			wantErr: "want a value 0-127",
		},
		{
			name:    "ucodeSPL exceeds 255",
			modify:  func(v url.Values) { v.Set("ucodeSPL", "256") },
			wantErr: "want a value 0-255",
		},
		{
			name:    "negative value",
			modify:  func(v url.Values) { v.Set("blSPL", "-1") },
			wantErr: "want a value 0-127",
		},
		{
			name:    "non-numeric value",
			modify:  func(v url.Values) { v.Set("teeSPL", "invalid") },
			wantErr: "want a value 0-127",
		},
		{
			name:    "unexpected argument",
			modify:  func(v url.Values) { v.Set("unknown", "1") },
			wantErr: "unexpected KDS TCB version URL argument",
		},
		{
			name:    "duplicate parameter",
			modify:  func(v url.Values) { v["fmcSPL"] = []string{"1", "2"} },
			wantErr: "expected exactly one value",
		},
		{
			name:    "empty parameter value list",
			modify:  func(v url.Values) { v["fmcSPL"] = []string{} },
			wantErr: "expected exactly one value",
		},
		{
			name:    "missing parameter",
			modify:  func(v url.Values) { v.Del("snpSPL") },
			wantErr: `missing KDS TCB version URL argument "snpSPL"`,
		},
		{
			name: "V0 query without fmcSPL",
			modify: func(v url.Values) {
				for key := range v {
					delete(v, key)
				}
				for key, vals := range (TCBVersionV0{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, UcodeSpl: 4}).Values() {
					v[key] = vals
				}
			},
			wantErr: `missing KDS TCB version URL argument "fmcSPL"`,
		},
		{
			name: "no parameters",
			modify: func(v url.Values) {
				for key := range v {
					delete(v, key)
				}
			},
			wantErr: "missing KDS TCB version URL argument",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			values := validTCBV1Values()
			tc.modify(values)
			got, err := ParseTCBVersionV1(values)
			if err == nil {
				t.Fatalf("ParseTCBVersionV1(%v) = %v, want error containing %q", values, got, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("ParseTCBVersionV1(%v) error = %v, want containing %q", values, err, tc.wantErr)
			}
		})
	}
}

func TestParseTCBVersionV0(t *testing.T) {
	tcs := []struct {
		name   string
		values url.Values
		want   TCBVersionV0
	}{
		{
			name: "max legal boundaries",
			values: url.Values{
				"blSPL":    []string{"127"},
				"teeSPL":   []string{"127"},
				"snpSPL":   []string{"127"},
				"ucodeSPL": []string{"255"},
			},
			want: TCBVersionV0{BlSpl: 127, TeeSpl: 127, SnpSpl: 127, UcodeSpl: 255},
		},
		{
			name: "min legal boundaries",
			values: url.Values{
				"blSPL":    []string{"0"},
				"teeSPL":   []string{"0"},
				"snpSPL":   []string{"0"},
				"ucodeSPL": []string{"0"},
			},
			want: TCBVersionV0{},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTCBVersionV0(tc.values)
			if err != nil {
				t.Fatalf("ParseTCBVersionV0(%v) unexpected error: %v", tc.values, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ParseTCBVersionV0(%v) mismatch (-want +got):\n%s", tc.values, diff)
			}
		})
	}
}

// validTCBV0Values returns KDS query parameters that ParseTCBVersionV0 accepts.
func validTCBV0Values() url.Values {
	return TCBVersionV0{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, UcodeSpl: 4}.Values()
}

func TestParseTCBVersionV0_Errors(t *testing.T) {
	tcs := []struct {
		name    string
		modify  func(url.Values)
		wantErr string
	}{
		{
			name:    "blSPL exceeds 127",
			modify:  func(v url.Values) { v.Set("blSPL", "128") },
			wantErr: "want a value 0-127",
		},
		{
			name:    "ucodeSPL exceeds 255",
			modify:  func(v url.Values) { v.Set("ucodeSPL", "256") },
			wantErr: "want a value 0-255",
		},
		{
			name:    "negative value",
			modify:  func(v url.Values) { v.Set("teeSPL", "-1") },
			wantErr: "want a value 0-127",
		},
		{
			name:    "non-numeric value",
			modify:  func(v url.Values) { v.Set("snpSPL", "invalid") },
			wantErr: "want a value 0-127",
		},
		{
			name:    "unexpected argument",
			modify:  func(v url.Values) { v.Set("unknown", "1") },
			wantErr: `unexpected KDS TCB version URL argument "unknown"`,
		},
		{
			name:    "V1 query with fmcSPL",
			modify:  func(v url.Values) { v.Set("fmcSPL", "1") },
			wantErr: `unexpected KDS TCB version URL argument "fmcSPL"`,
		},
		{
			name:    "duplicate parameter",
			modify:  func(v url.Values) { v["blSPL"] = []string{"1", "2"} },
			wantErr: "expected exactly one value",
		},
		{
			name:    "empty parameter value list",
			modify:  func(v url.Values) { v["blSPL"] = []string{} },
			wantErr: "expected exactly one value",
		},
		{
			name:    "missing blSPL",
			modify:  func(v url.Values) { v.Del("blSPL") },
			wantErr: `missing KDS TCB version URL argument "blSPL"`,
		},
		{
			name:    "missing teeSPL",
			modify:  func(v url.Values) { v.Del("teeSPL") },
			wantErr: `missing KDS TCB version URL argument "teeSPL"`,
		},
		{
			name:    "missing snpSPL",
			modify:  func(v url.Values) { v.Del("snpSPL") },
			wantErr: `missing KDS TCB version URL argument "snpSPL"`,
		},
		{
			name:    "missing ucodeSPL",
			modify:  func(v url.Values) { v.Del("ucodeSPL") },
			wantErr: `missing KDS TCB version URL argument "ucodeSPL"`,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			values := validTCBV0Values()
			tc.modify(values)
			got, err := ParseTCBVersionV0(values)
			if err == nil {
				t.Fatalf("ParseTCBVersionV0(%v) = %v, want error containing %q", values, got, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("ParseTCBVersionV0(%v) error = %v, want containing %q", values, err, tc.wantErr)
			}
		})
	}
}

func TestDecomposeTCBVersion_StructVersion0(t *testing.T) {
	raw := uint64(0x0807060504030201)
	got, err := DecomposeTCBVersion(0, raw)
	if err != nil {
		t.Fatalf("DecomposeTCBVersion(0) failed: %v", err)
	}
	want := TCBVersionV0{
		BlSpl:    1,
		TeeSpl:   2,
		Spl4:     3,
		Spl5:     4,
		Spl6:     5,
		Spl7:     6,
		SnpSpl:   7,
		UcodeSpl: 8,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("DecomposeTCBVersion(0) mismatch (-want +got):\n%s", diff)
	}
}

func TestDecomposeTCBVersion_StructVersion1(t *testing.T) {
	raw := uint64(0x0807060504030201)
	got, err := DecomposeTCBVersion(1, raw)
	if err != nil {
		t.Fatalf("DecomposeTCBVersion(1) failed: %v", err)
	}
	want := TCBVersionV1{
		FmcSpl:   1,
		BlSpl:    2,
		TeeSpl:   3,
		SnpSpl:   4,
		Spl5:     5,
		Spl6:     6,
		Spl7:     7,
		UcodeSpl: 8,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("DecomposeTCBVersion(1) mismatch (-want +got):\n%s", diff)
	}
}

func TestDecomposeTCBVersion_Unsupported(t *testing.T) {
	raw := uint64(0x0807060504030201)
	if _, err := DecomposeTCBVersion(2, raw); err == nil {
		t.Errorf("DecomposeTCBVersion(2) expected error, got nil")
	}
}

func TestParseTCBVersion_StructVersion0(t *testing.T) {
	vals := TCBVersionV0{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, UcodeSpl: 4}.Values()
	got, err := ParseTCBVersion(0, vals)
	if err != nil {
		t.Fatalf("ParseTCBVersion(0) failed: %v", err)
	}
	want := TCBVersionV0{
		BlSpl:    1,
		TeeSpl:   2,
		SnpSpl:   3,
		UcodeSpl: 4,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ParseTCBVersion(0) mismatch (-want +got):\n%s", diff)
	}
}

func TestParseTCBVersion_StructVersion1(t *testing.T) {
	vals := TCBVersionV1{FmcSpl: 1, BlSpl: 2, TeeSpl: 3, SnpSpl: 4, UcodeSpl: 5}.Values()
	got, err := ParseTCBVersion(1, vals)
	if err != nil {
		t.Fatalf("ParseTCBVersion(1) failed: %v", err)
	}
	want := TCBVersionV1{
		FmcSpl:   1,
		BlSpl:    2,
		TeeSpl:   3,
		SnpSpl:   4,
		UcodeSpl: 5,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ParseTCBVersion(1) mismatch (-want +got):\n%s", diff)
	}
}

func TestParseTCBVersion_ErrorReturnsUntypedNil(t *testing.T) {
	badVals := url.Values{"blSPL": []string{"999"}}
	for _, v := range []uint8{0, 1} {
		got, err := ParseTCBVersion(v, badVals)
		if err == nil {
			t.Fatalf("ParseTCBVersion(%d) expected error, got nil", v)
		}
		if got != nil {
			t.Errorf("ParseTCBVersion(%d) expected nil interface, got %v", v, got)
		}
	}
}

func TestParseTCBVersion_Unsupported(t *testing.T) {
	got, err := ParseTCBVersion(2, url.Values{})
	if err == nil {
		t.Errorf("ParseTCBVersion(2) expected error, got nil")
	}
	if got != nil {
		t.Errorf("ParseTCBVersion(2) expected nil interface, got %v", got)
	}
}

func TestStructVersionForProductLine(t *testing.T) {
	tcs := []struct {
		productLine string
		want        uint8
	}{
		{"Milan", 0},
		{"Genoa", 0},
		{"Turin", 1},
	}
	for _, tc := range tcs {
		t.Run(tc.productLine, func(t *testing.T) {
			got, err := StructVersionForProductLine(tc.productLine)
			if err != nil {
				t.Fatalf("StructVersionForProductLine(%q) failed: %v", tc.productLine, err)
			}
			if got != tc.want {
				t.Errorf("StructVersionForProductLine(%q) = %d, want %d", tc.productLine, got, tc.want)
			}
		})
	}
}

func TestStructVersionForProductLine_Unknown(t *testing.T) {
	if _, err := StructVersionForProductLine("Unknown"); err == nil {
		t.Errorf("StructVersionForProductLine(Unknown) expected error, got nil")
	}
}

func TestDecomposeProductTCB(t *testing.T) {
	raw := uint64(0x0807060504030201)
	wantV0 := TCBVersionV0{
		BlSpl:    1,
		TeeSpl:   2,
		Spl4:     3,
		Spl5:     4,
		Spl6:     5,
		Spl7:     6,
		SnpSpl:   7,
		UcodeSpl: 8,
	}
	wantV1 := TCBVersionV1{
		FmcSpl:   1,
		BlSpl:    2,
		TeeSpl:   3,
		SnpSpl:   4,
		Spl5:     5,
		Spl6:     6,
		Spl7:     7,
		UcodeSpl: 8,
	}
	tcs := []struct {
		product string
		want    TCBVersion
	}{
		{"Milan", wantV0},
		{"Genoa", wantV0},
		{"Turin", wantV1},
	}
	for _, tc := range tcs {
		t.Run(tc.product, func(t *testing.T) {
			got, err := DecomposeProductTCB(tc.product, raw)
			if err != nil {
				t.Fatalf("DecomposeProductTCB(%q) failed: %v", tc.product, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("DecomposeProductTCB(%q) mismatch (-want +got):\n%s", tc.product, diff)
			}
		})
	}
}

func TestDecomposeProductTCB_Unknown(t *testing.T) {
	raw := uint64(0x0807060504030201)
	if _, err := DecomposeProductTCB("Unknown", raw); err == nil {
		t.Errorf("DecomposeProductTCB(Unknown) expected error, got nil")
	}
}

func TestParseProductTCB(t *testing.T) {
	wantV0 := TCBVersionV0{
		BlSpl:    1,
		TeeSpl:   2,
		SnpSpl:   3,
		UcodeSpl: 4,
	}
	wantV1 := TCBVersionV1{
		FmcSpl:   1,
		BlSpl:    2,
		TeeSpl:   3,
		SnpSpl:   4,
		UcodeSpl: 5,
	}
	tcs := []struct {
		product string
		values  url.Values
		want    TCBVersion
	}{
		{"Milan", wantV0.Values(), wantV0},
		{"Genoa", wantV0.Values(), wantV0},
		{"Turin", wantV1.Values(), wantV1},
	}
	for _, tc := range tcs {
		t.Run(tc.product, func(t *testing.T) {
			got, err := ParseProductTCB(tc.product, tc.values)
			if err != nil {
				t.Fatalf("ParseProductTCB(%q) failed: %v", tc.product, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ParseProductTCB(%q) mismatch (-want +got):\n%s", tc.product, diff)
			}
		})
	}
}

func TestParseProductTCB_Unknown(t *testing.T) {
	if _, err := ParseProductTCB("Unknown", url.Values{}); err == nil {
		t.Errorf("ParseProductTCB(Unknown) expected error, got nil")
	}
}

func TestVcekCertificateExtensions_UnsupportedStructVersion(t *testing.T) {
	cert, err := x509.ParseCertificate(testdata.VcekBytes)
	if err != nil {
		t.Fatalf("x509.ParseCertificate(testdata.VcekBytes) failed: %v", err)
	}
	version, err := asn1.Marshal(2)
	if err != nil {
		t.Fatalf("asn1.Marshal(2) failed: %v", err)
	}
	for i := range cert.Extensions {
		if cert.Extensions[i].Id.Equal(OidStructVersion) {
			cert.Extensions[i].Value = version
		}
	}
	if got, err := VcekCertificateExtensions(cert); err == nil {
		t.Errorf("VcekCertificateExtensions(Milan VCEK with structVersion 2) = %+v, nil, want error", got)
	}
}

type unsupportedTCB struct{ TCBVersion }

func TestVCEKCertURL_Products(t *testing.T) {
	hwid64 := make([]byte, abi.ChipIDSize)
	hwid64[0] = 0xfe
	hwid64[abi.ChipIDSize-1] = 0xc0
	hwid8 := []byte{0xfe, 0, 0, 0, 0, 0, 0, 0xc0}
	turinPadded := make([]byte, abi.ChipIDSize)
	copy(turinPadded, hwid8)

	tcs := []struct {
		name    string
		product string
		hwid    []byte
		tcb     TCBVersion
		want    string
	}{
		{
			name:    "genoa_max_spl_omits_reserved",
			product: "Genoa",
			hwid:    hwid64,
			tcb:     TCBVersionV0{BlSpl: 127, TeeSpl: 127, Spl4: 9, Spl5: 8, Spl6: 7, Spl7: 6, SnpSpl: 127, UcodeSpl: 255},
			want:    "https://kdsintf.amd.com/vcek/v1/Genoa/fe0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c0?blSPL=127&snpSPL=127&teeSPL=127&ucodeSPL=255",
		},
		{
			name:    "turin_8_byte_hwid_omits_reserved",
			product: "Turin",
			hwid:    hwid8,
			tcb:     TCBVersionV1{FmcSpl: 127, BlSpl: 127, TeeSpl: 127, SnpSpl: 127, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 255},
			want:    "https://kdsintf.amd.com/vcek/v1/Turin/fe000000000000c0?blSPL=127&fmcSPL=127&snpSPL=127&teeSPL=127&ucodeSPL=255",
		},
		{
			name:    "turin_64_byte_zero_padded_chip_id",
			product: "Turin",
			hwid:    turinPadded,
			tcb:     TCBVersionV1{FmcSpl: 1, BlSpl: 2, TeeSpl: 3, SnpSpl: 4, UcodeSpl: 5},
			want:    "https://kdsintf.amd.com/vcek/v1/Turin/fe000000000000c0?blSPL=2&fmcSPL=1&snpSPL=4&teeSPL=3&ucodeSPL=5",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VCEKCertURL(tc.product, tc.hwid, tc.tcb)
			if err != nil {
				t.Fatalf("VCEKCertURL(%q, %x, %#v) failed: %v", tc.product, tc.hwid, tc.tcb, err)
			}
			if got != tc.want {
				t.Errorf("VCEKCertURL(%q, %x, %#v) = %q, want %q", tc.product, tc.hwid, tc.tcb, got, tc.want)
			}
		})
	}
}

func TestVCEKCertURL_RoundTripV0(t *testing.T) {
	prop := func(genoa bool, hwid [abi.ChipIDSize]byte, bl, tee, snp, ucode uint8) bool {
		product := "Milan"
		if genoa {
			product = "Genoa"
		}
		tcb := TCBVersionV0{
			BlSpl:    bl & 0x7f,
			TeeSpl:   tee & 0x7f,
			SnpSpl:   snp & 0x7f,
			UcodeSpl: ucode,
		}
		rawURL, err := VCEKCertURL(product, hwid[:], tcb)
		if err != nil {
			t.Logf("VCEKCertURL(%q, %x, %#v) failed: %v", product, hwid, tcb, err)
			return false
		}
		got, err := ParseVCEKCertURL(rawURL)
		if err != nil {
			t.Logf("ParseVCEKCertURL(%q) failed: %v", rawURL, err)
			return false
		}
		want := VCEKCert{
			Product:     product,
			ProductLine: product,
			HWID:        hwid[:],
			TCB:         tcb,
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Logf("ParseVCEKCertURL(%q) mismatch (-want +got):\n%s", rawURL, diff)
			return false
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{Rand: rand.New(rand.NewSource(1))}); err != nil {
		t.Errorf("VCEKCertURL/ParseVCEKCertURL v0 round-trip failed: %v", err)
	}
}

func TestVCEKCertURL_RoundTripV1(t *testing.T) {
	prop := func(padded bool, hwid [abi.TurinSiliconIDSize]byte, fmc, bl, tee, snp, ucode uint8) bool {
		tcb := TCBVersionV1{
			FmcSpl:   fmc & 0x7f,
			BlSpl:    bl & 0x7f,
			TeeSpl:   tee & 0x7f,
			SnpSpl:   snp & 0x7f,
			UcodeSpl: ucode,
		}
		inputHWID := hwid[:]
		if padded {
			var chipID [abi.ChipIDSize]byte
			copy(chipID[:], hwid[:])
			inputHWID = chipID[:]
		}
		rawURL, err := VCEKCertURL("Turin", inputHWID, tcb)
		if err != nil {
			t.Logf("VCEKCertURL(%q, %x, %#v) failed: %v", "Turin", inputHWID, tcb, err)
			return false
		}
		got, err := ParseVCEKCertURL(rawURL)
		if err != nil {
			t.Logf("ParseVCEKCertURL(%q) failed: %v", rawURL, err)
			return false
		}
		want := VCEKCert{
			Product:     "Turin",
			ProductLine: "Turin",
			HWID:        hwid[:],
			TCB:         tcb,
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Logf("ParseVCEKCertURL(%q) mismatch (-want +got):\n%s", rawURL, diff)
			return false
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{Rand: rand.New(rand.NewSource(1))}); err != nil {
		t.Errorf("VCEKCertURL/ParseVCEKCertURL v1 round-trip failed: %v", err)
	}
}

func TestVLEKCertURL_RoundTripV0(t *testing.T) {
	prop := func(genoa bool, bl, tee, snp, ucode uint8) bool {
		product := "Milan"
		if genoa {
			product = "Genoa"
		}
		tcb := TCBVersionV0{
			BlSpl:    bl & 0x7f,
			TeeSpl:   tee & 0x7f,
			SnpSpl:   snp & 0x7f,
			UcodeSpl: ucode,
		}
		rawURL, err := VLEKCertURL(product, tcb)
		if err != nil {
			t.Logf("VLEKCertURL(%q, %#v) failed: %v", product, tcb, err)
			return false
		}
		got, err := ParseVLEKCertURL(rawURL)
		if err != nil {
			t.Logf("ParseVLEKCertURL(%q) failed: %v", rawURL, err)
			return false
		}
		want := VLEKCert{
			Product:     product,
			ProductLine: product,
			TCB:         tcb,
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Logf("ParseVLEKCertURL(%q) mismatch (-want +got):\n%s", rawURL, diff)
			return false
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{Rand: rand.New(rand.NewSource(1))}); err != nil {
		t.Errorf("VLEKCertURL/ParseVLEKCertURL v0 round-trip failed: %v", err)
	}
}

func TestVLEKCertURL_RoundTripV1(t *testing.T) {
	prop := func(fmc, bl, tee, snp, ucode uint8) bool {
		tcb := TCBVersionV1{
			FmcSpl:   fmc & 0x7f,
			BlSpl:    bl & 0x7f,
			TeeSpl:   tee & 0x7f,
			SnpSpl:   snp & 0x7f,
			UcodeSpl: ucode,
		}
		rawURL, err := VLEKCertURL("Turin", tcb)
		if err != nil {
			t.Logf("VLEKCertURL(%q, %#v) failed: %v", "Turin", tcb, err)
			return false
		}
		got, err := ParseVLEKCertURL(rawURL)
		if err != nil {
			t.Logf("ParseVLEKCertURL(%q) failed: %v", rawURL, err)
			return false
		}
		want := VLEKCert{
			Product:     "Turin",
			ProductLine: "Turin",
			TCB:         tcb,
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Logf("ParseVLEKCertURL(%q) mismatch (-want +got):\n%s", rawURL, diff)
			return false
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{Rand: rand.New(rand.NewSource(1))}); err != nil {
		t.Errorf("VLEKCertURL/ParseVLEKCertURL v1 round-trip failed: %v", err)
	}
}

func TestVCEKCertURL_Errors(t *testing.T) {
	turinNonZeroTail := make([]byte, abi.ChipIDSize)
	turinNonZeroTail[0] = 0xfe
	turinNonZeroTail[8] = 0x01

	tcs := []struct {
		name    string
		product string
		hwid    []byte
		tcb     TCBVersion
	}{
		{name: "turin_v0_tcb", product: "Turin", hwid: make([]byte, 8), tcb: TCBVersionV0{}},
		{name: "milan_v1_tcb", product: "Milan", hwid: make([]byte, 64), tcb: TCBVersionV1{}},
		{name: "genoa_v1_tcb", product: "Genoa", hwid: make([]byte, 64), tcb: TCBVersionV1{}},
		{name: "nil_tcb", product: "Turin", hwid: make([]byte, 8), tcb: nil},
		{name: "unsupported_tcb_type", product: "Turin", hwid: make([]byte, 8), tcb: unsupportedTCB{}},
		{name: "unknown_product", product: "UnknownProduct", hwid: make([]byte, 8), tcb: TCBVersionV1{}},
		{name: "milan_bl_spl_above_127", product: "Milan", hwid: make([]byte, 64), tcb: TCBVersionV0{BlSpl: 128}},
		{name: "milan_tee_spl_above_127", product: "Milan", hwid: make([]byte, 64), tcb: TCBVersionV0{TeeSpl: 128}},
		{name: "milan_snp_spl_above_127", product: "Milan", hwid: make([]byte, 64), tcb: TCBVersionV0{SnpSpl: 128}},
		{name: "turin_fmc_spl_above_127", product: "Turin", hwid: make([]byte, 8), tcb: TCBVersionV1{FmcSpl: 128}},
		{name: "turin_bl_spl_above_127", product: "Turin", hwid: make([]byte, 8), tcb: TCBVersionV1{BlSpl: 128}},
		{name: "turin_tee_spl_above_127", product: "Turin", hwid: make([]byte, 8), tcb: TCBVersionV1{TeeSpl: 128}},
		{name: "turin_snp_spl_above_127", product: "Turin", hwid: make([]byte, 8), tcb: TCBVersionV1{SnpSpl: 128}},
		{name: "milan_8_byte_hwid", product: "Milan", hwid: make([]byte, 8), tcb: TCBVersionV0{}},
		{name: "milan_empty_hwid", product: "Milan", hwid: nil, tcb: TCBVersionV0{}},
		{name: "genoa_8_byte_hwid", product: "Genoa", hwid: make([]byte, 8), tcb: TCBVersionV0{}},
		{name: "turin_empty_hwid", product: "Turin", hwid: nil, tcb: TCBVersionV1{}},
		{name: "turin_16_byte_hwid", product: "Turin", hwid: make([]byte, 16), tcb: TCBVersionV1{}},
		{name: "turin_nonzero_chip_id_tail", product: "Turin", hwid: turinNonZeroTail, tcb: TCBVersionV1{}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := VCEKCertURL(tc.product, tc.hwid, tc.tcb); err == nil { // if NO error
				t.Errorf("VCEKCertURL(%q, %x, %#v) = %q, nil, want error", tc.product, tc.hwid, tc.tcb, got)
			}
		})
	}
}

func TestVLEKCertURL(t *testing.T) {
	tcs := []struct {
		name    string
		product string
		tcb     TCBVersion
		want    string
	}{
		{
			name:    "milan",
			product: "Milan",
			tcb:     TCBVersionV0{BlSpl: 2, TeeSpl: 3, Spl4: 9, SnpSpl: 4, UcodeSpl: 5},
			want:    "https://kdsintf.amd.com/vlek/v1/Milan/cert?blSPL=2&snpSPL=4&teeSPL=3&ucodeSPL=5",
		},
		{
			name:    "genoa",
			product: "Genoa",
			tcb:     TCBVersionV0{BlSpl: 127, TeeSpl: 127, SnpSpl: 127, UcodeSpl: 255},
			want:    "https://kdsintf.amd.com/vlek/v1/Genoa/cert?blSPL=127&snpSPL=127&teeSPL=127&ucodeSPL=255",
		},
		{
			name:    "turin",
			product: "Turin",
			tcb:     TCBVersionV1{FmcSpl: 1, BlSpl: 2, TeeSpl: 3, SnpSpl: 4, Spl5: 9, UcodeSpl: 5},
			want:    "https://kdsintf.amd.com/vlek/v1/Turin/cert?blSPL=2&fmcSPL=1&snpSPL=4&teeSPL=3&ucodeSPL=5",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := VLEKCertURL(tc.product, tc.tcb)
			if err != nil {
				t.Fatalf("VLEKCertURL(%q, %#v) failed: %v", tc.product, tc.tcb, err)
			}
			if got != tc.want {
				t.Errorf("VLEKCertURL(%q, %#v) = %q, want %q", tc.product, tc.tcb, got, tc.want)
			}
		})
	}
}

func TestVLEKCertURL_Errors(t *testing.T) {
	tcs := []struct {
		name    string
		product string
		tcb     TCBVersion
	}{
		{name: "nil_tcb", product: "Turin", tcb: nil},
		{name: "unsupported_tcb_type", product: "Turin", tcb: unsupportedTCB{}},
		{name: "unknown_product", product: "UnknownProduct", tcb: TCBVersionV1{}},
		{name: "turin_v0_tcb", product: "Turin", tcb: TCBVersionV0{}},
		{name: "milan_v1_tcb", product: "Milan", tcb: TCBVersionV1{}},
		{name: "turin_fmc_spl_above_127", product: "Turin", tcb: TCBVersionV1{FmcSpl: 128}},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := VLEKCertURL(tc.product, tc.tcb); err == nil { // if NO error
				t.Errorf("VLEKCertURL(%q, %#v) = %q, nil, want error", tc.product, tc.tcb, got)
			}
		})
	}
}

func TestParseVCEKCertURL_Turin(t *testing.T) {
	rawURL := "https://kdsintf.amd.com/vcek/v1/Turin/fe000000000000c0?blSPL=2&fmcSPL=1&snpSPL=4&teeSPL=3&ucodeSPL=5"
	got, err := ParseVCEKCertURL(rawURL)
	if err != nil {
		t.Fatalf("ParseVCEKCertURL(%q) failed: %v", rawURL, err)
	}
	want := VCEKCert{
		Product:     "Turin",
		ProductLine: "Turin",
		HWID:        []byte{0xfe, 0, 0, 0, 0, 0, 0, 0xc0},
		TCB: TCBVersionV1{
			FmcSpl:   1,
			BlSpl:    2,
			TeeSpl:   3,
			SnpSpl:   4,
			UcodeSpl: 5,
		},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ParseVCEKCertURL(%q) mismatch (-want +got):\n%s", rawURL, diff)
	}
}

func TestParseVCEKCertURL_ProductErrors(t *testing.T) {
	tcs := []struct {
		name string
		url  string
	}{
		{
			name: "milan_with_fmc_spl",
			url:  "https://kdsintf.amd.com/vcek/v1/Milan/00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000?blSPL=2&fmcSPL=1&snpSPL=4&teeSPL=3&ucodeSPL=5",
		},
		{
			name: "genoa_with_fmc_spl",
			url:  "https://kdsintf.amd.com/vcek/v1/Genoa/00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000?blSPL=2&fmcSPL=1&snpSPL=4&teeSPL=3&ucodeSPL=5",
		},
		{
			name: "turin_64_byte_hwid",
			url:  "https://kdsintf.amd.com/vcek/v1/Turin/00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000?blSPL=2&fmcSPL=1&snpSPL=4&teeSPL=3&ucodeSPL=5",
		},
		{
			name: "milan_8_byte_hwid",
			url:  "https://kdsintf.amd.com/vcek/v1/Milan/0102030405060708?blSPL=1&snpSPL=2&teeSPL=3&ucodeSPL=4",
		},
		{
			name: "turin_non_hex_hwid",
			url:  "https://kdsintf.amd.com/vcek/v1/Turin/zzzzzzzzzzzzzzzz?blSPL=2&fmcSPL=1&snpSPL=4&teeSPL=3&ucodeSPL=5",
		},
		{
			name: "turin_missing_fmc_spl",
			url:  "https://kdsintf.amd.com/vcek/v1/Turin/fe000000000000c0?blSPL=2&snpSPL=4&teeSPL=3&ucodeSPL=5",
		},
		{
			name: "unknown_product",
			url:  "https://kdsintf.amd.com/vcek/v1/Unknown/fe000000000000c0?blSPL=0&snpSPL=0&teeSPL=0&ucodeSPL=0",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ParseVCEKCertURL(tc.url); err == nil { // if NO error
				t.Errorf("ParseVCEKCertURL(%q) = %+v, nil, want error", tc.url, got)
			}
		})
	}
}

func TestParseVLEKCertURL_Products(t *testing.T) {
	tcs := []struct {
		name string
		url  string
		want VLEKCert
	}{
		{
			name: "milan",
			url:  "https://kdsintf.amd.com/vlek/v1/Milan/cert?blSPL=2&snpSPL=4&teeSPL=3&ucodeSPL=5",
			want: VLEKCert{
				Product:     "Milan",
				ProductLine: "Milan",
				TCB:         TCBVersionV0{BlSpl: 2, TeeSpl: 3, SnpSpl: 4, UcodeSpl: 5},
			},
		},
		{
			name: "genoa",
			url:  "https://kdsintf.amd.com/vlek/v1/Genoa/cert?blSPL=2&snpSPL=4&teeSPL=3&ucodeSPL=5",
			want: VLEKCert{
				Product:     "Genoa",
				ProductLine: "Genoa",
				TCB:         TCBVersionV0{BlSpl: 2, TeeSpl: 3, SnpSpl: 4, UcodeSpl: 5},
			},
		},
		{
			name: "turin",
			url:  "https://kdsintf.amd.com/vlek/v1/Turin/cert?blSPL=2&fmcSPL=1&snpSPL=4&teeSPL=3&ucodeSPL=5",
			want: VLEKCert{
				Product:     "Turin",
				ProductLine: "Turin",
				TCB:         TCBVersionV1{FmcSpl: 1, BlSpl: 2, TeeSpl: 3, SnpSpl: 4, UcodeSpl: 5},
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseVLEKCertURL(tc.url)
			if err != nil {
				t.Fatalf("ParseVLEKCertURL(%q) failed: %v", tc.url, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ParseVLEKCertURL(%q) mismatch (-want +got):\n%s", tc.url, diff)
			}
		})
	}
}

func TestParseVLEKCertURL_Errors(t *testing.T) {
	tcs := []struct {
		name string
		url  string
	}{
		{
			name: "milan_with_fmc_spl",
			url:  "https://kdsintf.amd.com/vlek/v1/Milan/cert?blSPL=2&fmcSPL=1&snpSPL=4&teeSPL=3&ucodeSPL=5",
		},
		{
			name: "turin_missing_fmc_spl",
			url:  "https://kdsintf.amd.com/vlek/v1/Turin/cert?blSPL=2&snpSPL=4&teeSPL=3&ucodeSPL=5",
		},
		{
			name: "unknown_product",
			url:  "https://kdsintf.amd.com/vlek/v1/Unknown/cert?blSPL=0&snpSPL=0&teeSPL=0&ucodeSPL=0",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ParseVLEKCertURL(tc.url); err == nil { // if NO error
				t.Errorf("ParseVLEKCertURL(%q) = %+v, nil, want error", tc.url, got)
			}
		})
	}
}
