package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ql/compute-lease/internal/reports"
)

var leaseIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func (s *Server) registerResources(srv *sdk.Server) {
	srv.AddResource(&sdk.Resource{
		URI: "catalog://models", Name: "models", Title: "Models catalog",
		Description: "Public catalog of models available for lease.",
		MIMEType:    "application/json",
	}, s.resourceCatalogModels)
	srv.AddResource(&sdk.Resource{
		URI: "catalog://machines", Name: "machines", Title: "Machines catalog",
		Description: "Public catalog of node classes and regional machine offerings.",
		MIMEType:    "application/json",
	}, s.resourceCatalogMachines)
	srv.AddResource(&sdk.Resource{
		URI: "policy://current", Name: "current_policy", Title: "Current policy",
		Description: "Current human-owned policy version for the bound agent.",
		MIMEType:    "application/json",
	}, s.resourcePolicyCurrent)
	srv.AddResource(&sdk.Resource{
		URI: "report://summary", Name: "summary_report", Title: "Summary report",
		Description: "Wallet-scoped summary report JSON with source_refs.",
		MIMEType:    "application/json",
	}, s.resourceReportSummary)
	srv.AddResourceTemplate(&sdk.ResourceTemplate{
		URITemplate: "contract://{lease_id}", Name: "lease_contract", Title: "Lease contract",
		Description: "Signed LeaseContract JSON for one lease owned by the current agent.",
		MIMEType:    "application/json",
	}, s.resourceLeaseContract)
}

func resourceJSON(uri string, v any) (*sdk.ReadResourceResult, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, errors.New("failed to encode resource")
	}
	return resourceBytes(uri, b), nil
}

func resourceBytes(uri string, body []byte) *sdk.ReadResourceResult {
	return &sdk.ReadResourceResult{
		Contents: []*sdk.ResourceContents{{
			URI:      uri,
			MIMEType: "application/json",
			Text:     strings.TrimSpace(string(body)),
		}},
	}
}

func resourceFailure(err error) error {
	return errors.New(string(errorEnvelope(err)))
}

func (s *Server) resourceCatalogModels(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
	res, err := s.client.CatalogModels(ctx)
	if err != nil {
		return nil, resourceFailure(err)
	}
	return resourceJSON(req.Params.URI, res)
}

func (s *Server) resourceCatalogMachines(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
	res, err := s.client.CatalogMachines(ctx, "")
	if err != nil {
		return nil, resourceFailure(err)
	}
	return resourceJSON(req.Params.URI, res)
}

func (s *Server) resourcePolicyCurrent(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
	res, err := s.client.GetPolicy(ctx)
	if err != nil {
		return nil, resourceFailure(err)
	}
	return resourceJSON(req.Params.URI, res)
}

func (s *Server) resourceReportSummary(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
	body, err := s.client.GetReport(ctx, reports.TypeSummary, "", "", "json")
	if err != nil {
		return nil, resourceFailure(err)
	}
	if !json.Valid(body) {
		return nil, errors.New(`{"spec_version":"1.1","error":{"code":"INTERNAL","http":500,"detail":"invalid report response","remediation":{"untrusted":false,"options":[]}}}`)
	}
	return resourceBytes(req.Params.URI, body), nil
}

func (s *Server) resourceLeaseContract(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
	uri := req.Params.URI
	const prefix = "contract://"
	if !strings.HasPrefix(uri, prefix) {
		return nil, sdk.ResourceNotFoundError(uri)
	}
	leaseID := strings.TrimPrefix(uri, prefix)
	if !leaseIDPattern.MatchString(leaseID) {
		return nil, sdk.ResourceNotFoundError(uri)
	}
	res, err := s.client.GetLeaseContract(ctx, leaseID)
	if err != nil {
		return nil, resourceFailure(err)
	}
	return resourceJSON(uri, res)
}
