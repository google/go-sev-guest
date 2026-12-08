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

package trust_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	test "github.com/google/go-sev-guest/testing"
	"github.com/google/go-sev-guest/verify/testdata"
	"github.com/google/go-sev-guest/verify/trust"
)

func TestRetryHTTPSGetter(t *testing.T) {
	testCases := map[string]struct {
		getter        *test.Getter
		timeout       time.Duration
		maxRetryDelay time.Duration
	}{
		"immediate success": {
			getter: &test.Getter{
				Responses: map[string][]test.GetResponse{
					"https://fetch.me": {
						{
							Occurrences: 1,
							Body:        []byte("content"),
							Error:       nil,
						},
					},
				},
			},
			timeout:       time.Second,
			maxRetryDelay: time.Millisecond,
		},
		"second success": {
			getter: &test.Getter{
				Responses: map[string][]test.GetResponse{
					"https://fetch.me": {
						{
							Occurrences: 1,
							Body:        []byte(""),
							Error:       errors.New("fail"),
						},
						{
							Occurrences: 1,
							Body:        []byte("content"),
							Error:       nil,
						},
					},
				},
			},
			timeout:       time.Second,
			maxRetryDelay: time.Millisecond,
		},
		"third success": {
			getter: &test.Getter{
				Responses: map[string][]test.GetResponse{
					"https://fetch.me": {
						{
							Occurrences: 2,
							Body:        []byte(""),
							Error:       errors.New("fail"),
						},
						{
							Occurrences: 1,
							Body:        []byte("content"),
							Error:       nil,
						},
					},
				},
			},
			timeout:       time.Second,
			maxRetryDelay: time.Millisecond,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			r := &trust.RetryHTTPSGetter{
				Timeout:       tc.timeout,
				MaxRetryDelay: tc.maxRetryDelay,
				Getter:        tc.getter,
			}

			body, err := r.Get("https://fetch.me")
			if !bytes.Equal(body, []byte("content")) {
				t.Errorf("expected '%s' but got '%s'", "content", body)
			}
			if err != nil {
				t.Errorf("expected no error, but got %s", err.Error())
			}
			tc.getter.Done(t)
		})
	}
}

func TestRetryHTTPSGetterAllFail(t *testing.T) {
	testGetter := &test.Getter{
		Responses: map[string][]test.GetResponse{
			"https://fetch.me": {
				{
					Occurrences: 1,
					Body:        []byte(""),
					Error:       errors.New("fail"),
				},
			},
		},
	}
	r := &trust.RetryHTTPSGetter{
		Timeout:       1 * time.Millisecond,
		MaxRetryDelay: 1 * time.Millisecond,
		Getter:        testGetter,
	}

	body, err := r.Get("https://fetch.me")
	if !bytes.Equal(body, []byte("")) {
		t.Errorf("expected empty body but got %q", body)
	}
	if err == nil {
		t.Errorf("expected error, but got none")
	}
	testGetter.Done(t)
}

func TestRetryHTTPSGetterContext(t *testing.T) {
	testGetter := &test.Getter{
		Responses: map[string][]test.GetResponse{
			"https://fetch.me": {
				{
					Occurrences: 1,
					Body:        []byte("content"),
					Error:       nil,
				},
			},
		},
	}
	r := &trust.RetryHTTPSGetter{
		MaxRetryDelay: 1 * time.Millisecond,
		Getter:        testGetter,
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	body, err := r.GetContext(ctx, "https://fetch.me")
	if !bytes.Equal(body, []byte("")) {
		t.Errorf("expected empty body but got %q", body)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected error %q, but got %q", context.Canceled, err)
	}
}

func TestGetProductChainNilGetter(t *testing.T) {
	getter := test.SimpleGetter(map[string][]byte{
		"https://kdsintf.amd.com/vcek/v1/Milan/cert_chain": trust.AskArkMilanVcekBytes,
	})
	if _, err := trust.GetProductChain("Milan", abi.VcekReportSigner, getter); err != nil {
		t.Fatalf("Setup: GetProductChain() failed: %v", err)
	}

	if _, err := trust.GetProductChain("Milan", abi.VcekReportSigner, nil); err == nil {
		t.Errorf("GetProductChain(_, _, nil) = _, nil, want error")
	}
}

type recordingGetter struct {
	getCalls int
}

func (r *recordingGetter) Get(_ string) ([]byte, error) {
	r.getCalls++
	return []byte{}, nil
}

type recordingContextGetter struct {
	recordingGetter
	getContextCalls int
}

func (r *recordingContextGetter) GetContext(_ context.Context, _ string) ([]byte, error) {
	r.getContextCalls++
	return []byte{}, nil
}

func TestGetWith(t *testing.T) {
	url := ""
	t.Run("HTTPSGetter uses Get", func(t *testing.T) {
		contextGetter := recordingContextGetter{}
		if _, err := trust.GetWith(context.Background(), &contextGetter.recordingGetter, url); err != nil {
			t.Fatalf("trust.GetWith returned an unexpected error: %v", err)
		}
		if contextGetter.getContextCalls != 0 {
			t.Errorf("wrong number of calls to GetContext: got %d, want 0", contextGetter.getContextCalls)
		}
		if contextGetter.recordingGetter.getCalls != 1 {
			t.Errorf("wrong number of calls to Get: got %d, want 1", contextGetter.getCalls)
		}
	})
	t.Run("ContextHTTPSGetter uses GetContext", func(t *testing.T) {
		contextGetter := recordingContextGetter{}
		if _, err := trust.GetWith(context.Background(), &contextGetter, url); err != nil {
			t.Fatalf("trust.GetWith returned an unexpected error: %v", err)
		}
		if contextGetter.getContextCalls != 1 {
			t.Errorf("wrong number of calls to GetContext: got %d, want 1", contextGetter.getContextCalls)
		}
		if contextGetter.recordingGetter.getCalls != 0 {
			t.Errorf("wrong number of calls to Get: got %d, want 0", contextGetter.getCalls)
		}
	})

}

func TestGetWithNilGetter(t *testing.T) {
	if _, err := trust.GetWith(context.Background(), nil, "https://fetch.me"); err == nil {
		t.Errorf("GetWith(_, nil, _) = _, nil, want error")
	}
}

func TestRetryHTTPSGetterNilGetter(t *testing.T) {
	r := &trust.RetryHTTPSGetter{MaxRetryDelay: time.Millisecond}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := r.GetContext(ctx, "https://fetch.me"); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("GetContext() = _, %v, want an error without retrying until the deadline", err)
	}
}

// Ensure that the HTTPSGetters implement the expected interfaces.
var (
	_ = trust.HTTPSGetter(&trust.SimpleHTTPSGetter{})
	_ = trust.HTTPSGetter(&trust.RetryHTTPSGetter{})
	_ = trust.ContextHTTPSGetter(&trust.SimpleHTTPSGetter{})
	_ = trust.ContextHTTPSGetter(&trust.RetryHTTPSGetter{})
)

func FuzzParseCert(f *testing.F) {
	vcekPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: testdata.VcekBytes,
	})
	f.Add([]byte{})
	f.Add(testdata.VcekBytes)
	f.Add(vcekPEM)
	f.Add(append(append([]byte{}, vcekPEM...), vcekPEM...))
	f.Add(append(append([]byte{}, vcekPEM...), "trailing"...))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = trust.ParseCert(data)
	})
}

func TestEmbeddedProductCerts(t *testing.T) {
	tcs := []struct {
		name string
		data []byte
		vlek bool
	}{
		{name: "Milan VCEK", data: trust.AskArkMilanVcekBytes},
		{name: "Milan VLEK", data: trust.AskArkMilanVlekBytes, vlek: true},
		{name: "Genoa VCEK", data: trust.AskArkGenoaVcekBytes},
		{name: "Genoa VLEK", data: trust.AskArkGenoaVlekBytes, vlek: true},
		{name: "Turin VCEK", data: trust.AskArkTurinVcekBytes},
		{name: "Turin VLEK", data: trust.AskArkTurinVlekBytes, vlek: true},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			certs := &trust.ProductCerts{}
			if err := certs.FromKDSCertBytes(tc.data); err != nil {
				t.Fatalf("FromKDSCertBytes() = %v, want nil", err)
			}
			if certs.Ark == nil {
				t.Error("ARK is nil")
			}
			if tc.vlek {
				if certs.Asvk == nil || certs.Ask != nil {
					t.Errorf("got ASK %v, ASVK %v, want only an ASVK", certs.Ask != nil, certs.Asvk != nil)
				}
			} else {
				if certs.Ask == nil || certs.Asvk != nil {
					t.Errorf("got ASK %v, ASVK %v, want only an ASK", certs.Ask != nil, certs.Asvk != nil)
				}
			}
		})
	}
}
