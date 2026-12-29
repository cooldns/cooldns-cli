package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultTimeout = 30 * time.Second

type Client struct {
	BaseURL string
	Token   string
	Version string
	HTTP    *http.Client
}

type APIError struct {
	Status  int
	Code    string
	Message string
	Errors  map[string][]string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}

	if e.Code != "" {
		return e.Code
	}

	for _, messages := range e.Errors {
		if len(messages) > 0 {
			return messages[0]
		}
	}

	return fmt.Sprintf("request failed with status %d", e.Status)
}

func New(baseURL, token, version string) *Client {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "https://api.cooldns.one/api/v1"
	}

	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		Version: version,
		HTTP:    &http.Client{Timeout: DefaultTimeout},
	}
}

func (c *Client) request(ctx context.Context, method, path string, query url.Values, body any) ([]byte, error) {
	target := c.BaseURL + path

	if len(query) > 0 {
		target += "?" + query.Encode()
	}

	var reader io.Reader

	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}

		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cooldns-cli/"+c.Version)
	req.Header.Set("X-Cooldns-Client", "cli")

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultTimeout}
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach the CoolDNS API: %w", err)
	}

	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}

	return nil, parseAPIError(resp.StatusCode, raw)
}

func parseAPIError(status int, raw []byte) *APIError {
	out := &APIError{Status: status}

	var parsed struct {
		Message string              `json:"message"`
		Error   string              `json:"error"`
		Errors  map[string][]string `json:"errors"`
	}

	if len(raw) > 0 && json.Unmarshal(raw, &parsed) == nil {
		out.Message = parsed.Message
		out.Code = parsed.Error
		out.Errors = parsed.Errors
	}

	if out.Message == "" {
		for _, messages := range out.Errors {
			if len(messages) > 0 {
				out.Message = messages[0]
				break
			}
		}
	}

	return out
}

func decode[T any](raw []byte) (T, error) {
	var value T

	if len(bytes.TrimSpace(raw)) == 0 {
		return value, nil
	}

	err := json.Unmarshal(raw, &value)

	return value, err
}

func decodeResource[T any](raw []byte) (T, error) {
	var envelope struct {
		Data *T `json:"data"`
	}

	if err := json.Unmarshal(raw, &envelope); err == nil && envelope.Data != nil {
		return *envelope.Data, nil
	}

	return decode[T](raw)
}

func decodeList[T any](raw []byte) ([]T, error) {
	var envelope struct {
		Data []T `json:"data"`
	}

	if err := json.Unmarshal(raw, &envelope); err == nil && envelope.Data != nil {
		return envelope.Data, nil
	}

	var direct []T
	err := json.Unmarshal(raw, &direct)

	return direct, err
}

func (c *Client) Me(ctx context.Context) (*User, error) {
	raw, err := c.request(ctx, http.MethodGet, "/me", nil, nil)
	if err != nil {
		return nil, err
	}

	user, err := decodeResource[User](raw)
	if err != nil {
		return nil, err
	}

	return &user, nil
}

func (c *Client) Account(ctx context.Context) (*Account, error) {
	raw, err := c.request(ctx, http.MethodGet, "/account", nil, nil)
	if err != nil {
		return nil, err
	}

	account, err := decode[Account](raw)
	if err != nil {
		return nil, err
	}

	return &account, nil
}

func (c *Client) Profiles(ctx context.Context) ([]Profile, error) {
	raw, err := c.request(ctx, http.MethodGet, "/profiles", nil, nil)
	if err != nil {
		return nil, err
	}

	return decodeList[Profile](raw)
}

func (c *Client) Profile(ctx context.Context, id string) (*Profile, error) {
	raw, err := c.request(ctx, http.MethodGet, "/profiles/"+url.PathEscape(id), nil, nil)
	if err != nil {
		return nil, err
	}

	profile, err := decodeResource[Profile](raw)
	if err != nil {
		return nil, err
	}

	return &profile, nil
}

func (c *Client) UpdateProfile(ctx context.Context, id string, patch map[string]any) (*Profile, error) {
	raw, err := c.request(ctx, http.MethodPatch, "/profiles/"+url.PathEscape(id), nil, patch)
	if err != nil {
		return nil, err
	}

	profile, err := decodeResource[Profile](raw)
	if err != nil {
		return nil, err
	}

	return &profile, nil
}

func (c *Client) Blocklists(ctx context.Context) ([]Blocklist, error) {
	raw, err := c.request(ctx, http.MethodGet, "/blocklists", nil, nil)
	if err != nil {
		return nil, err
	}

	return decodeList[Blocklist](raw)
}

func (c *Client) Logs(ctx context.Context, profileID string, action, search string, limit int) (*LogsResponse, error) {
	query := url.Values{}

	if action != "" {
		query.Set("action", action)
	}

	if search != "" {
		query.Set("search", search)
	}

	if limit > 0 {
		query.Set("limit", fmt.Sprintf("%d", limit))
	}

	raw, err := c.request(ctx, http.MethodGet, "/profiles/"+url.PathEscape(profileID)+"/logs", query, nil)
	if err != nil {
		return nil, err
	}

	response, err := decode[LogsResponse](raw)
	if err != nil {
		return nil, err
	}

	return &response, nil
}

func (c *Client) ClearLogs(ctx context.Context, profileID string) (*ClearLogsResponse, error) {
	raw, err := c.request(ctx, http.MethodDelete, "/profiles/"+url.PathEscape(profileID)+"/logs", nil, nil)
	if err != nil {
		return nil, err
	}

	response, err := decode[ClearLogsResponse](raw)
	if err != nil {
		return nil, err
	}

	return &response, nil
}

func (c *Client) BlockReasons(ctx context.Context, profileID string) (*BlockReasonsResponse, error) {
	raw, err := c.request(ctx, http.MethodGet, "/profiles/"+url.PathEscape(profileID)+"/block-reasons", nil, nil)
	if err != nil {
		return nil, err
	}

	response, err := decode[BlockReasonsResponse](raw)
	if err != nil {
		return nil, err
	}

	return &response, nil
}

func (c *Client) TopDomains(ctx context.Context, profileID string) (*TopDomainsResponse, error) {
	raw, err := c.request(ctx, http.MethodGet, "/profiles/"+url.PathEscape(profileID)+"/top-domains", nil, nil)
	if err != nil {
		return nil, err
	}

	response, err := decode[TopDomainsResponse](raw)
	if err != nil {
		return nil, err
	}

	return &response, nil
}

func (c *Client) Logout(ctx context.Context) error {
	_, err := c.request(ctx, http.MethodPost, "/logout", nil, nil)

	return err
}

func (c *Client) DeviceStart(ctx context.Context, clientName string) (*DeviceStart, error) {
	raw, err := c.request(ctx, http.MethodPost, "/auth/device/start", nil, map[string]string{
		"client_name": clientName,
	})
	if err != nil {
		return nil, err
	}

	start, err := decode[DeviceStart](raw)
	if err != nil {
		return nil, err
	}

	return &start, nil
}

func (c *Client) DevicePending(ctx context.Context, code string) (*DevicePending, error) {
	raw, err := c.request(ctx, http.MethodGet, "/auth/device/pending", url.Values{"code": {code}}, nil)
	if err != nil {
		return nil, err
	}

	pending, err := decode[DevicePending](raw)
	if err != nil {
		return nil, err
	}

	return &pending, nil
}

func (c *Client) DeviceApprove(ctx context.Context, code, action, scope string) error {
	body := map[string]string{
		"code":   code,
		"action": action,
	}

	if action == "approve" {
		body["scope"] = scope
	}

	_, err := c.request(ctx, http.MethodPost, "/auth/device/approve", nil, body)

	return err
}

func (c *Client) DeviceToken(ctx context.Context, deviceCode string) (*DeviceTokenResponse, error) {
	raw, err := c.request(ctx, http.MethodPost, "/auth/device/token", nil, map[string]string{
		"device_code": deviceCode,
	})
	if err != nil {
		return nil, err
	}

	result, err := decode[DeviceTokenResponse](raw)
	if err != nil {
		return nil, err
	}

	return &result, nil
}

func IsAPIError(err error, status int) (*APIError, bool) {
	var apiErr *APIError

	if errors.As(err, &apiErr) && apiErr.Status == status {
		return apiErr, true
	}

	return nil, false
}
