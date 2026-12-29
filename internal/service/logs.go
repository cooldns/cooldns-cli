package service

import (
	"context"
	"fmt"
)

type LogsClearResult struct {
	ProfileID           string `json:"profile_id"`
	DNSID               string `json:"dns_id"`
	QueryLogsDeleted    int    `json:"query_logs_deleted"`
	BlockReasonsDeleted int    `json:"block_reasons_deleted"`
	ClearedAt           string `json:"cleared_at"`
	Message             string `json:"message"`
}

// ClearLogs deletes a profile's detailed query logs and daily block reason
// totals. Monthly usage reports are not changed.
func (s *Service) ClearLogs(ctx context.Context, selector string) (*LogsClearResult, error) {
	profile, err := s.GetProfile(ctx, selector)
	if err != nil {
		return nil, err
	}

	response, err := s.Client.ClearLogs(ctx, profile.ID)
	if err != nil {
		return nil, err
	}

	message := fmt.Sprintf(
		"Cleared %d query log row(s) and %d block reason row(s) for %s",
		response.QueryLogsDeleted,
		response.BlockReasonsDeleted,
		profile.Name,
	)

	return &LogsClearResult{
		ProfileID:           profile.ID,
		DNSID:               profile.DNSID,
		QueryLogsDeleted:    response.QueryLogsDeleted,
		BlockReasonsDeleted: response.BlockReasonsDeleted,
		ClearedAt:           response.ClearedAt,
		Message:             message,
	}, nil
}
