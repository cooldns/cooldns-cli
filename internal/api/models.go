package api

type User struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Email         string `json:"email"`
	Plan          string `json:"plan"`
	Region        string `json:"region"`
	RegionLabel   string `json:"region_label"`
	IsAdmin       bool   `json:"is_admin"`
	EmailVerified *bool  `json:"email_verified"`
}

type Account struct {
	User struct {
		ID          int64  `json:"id"`
		Name        string `json:"name"`
		Email       string `json:"email"`
		Plan        string `json:"plan"`
		Region      string `json:"region"`
		RegionLabel string `json:"region_label"`
		IsAdmin     bool   `json:"is_admin"`
	} `json:"user"`
	Plan struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Queries int    `json:"queries"`
		FairUse bool   `json:"fair_use"`
	} `json:"plan"`
	Usage struct {
		Period    string  `json:"period"`
		Queries   int     `json:"queries"`
		Quota     int     `json:"quota"`
		Percent   float64 `json:"percent"`
		Level     int     `json:"level"`
		Unlimited bool    `json:"unlimited"`
	} `json:"usage"`
	CLIEnabled bool `json:"cli_enabled"`
}

type Profile struct {
	ID               string            `json:"id"`
	DNSID            string            `json:"dns_id"`
	Name             string            `json:"name"`
	Plan             string            `json:"plan"`
	MonthlyQuota     int               `json:"monthly_quota"`
	QueryLogging     bool              `json:"query_logging"`
	YouTubeAdReroute bool              `json:"youtube_ad_reroute"`
	Timezone         string            `json:"timezone"`
	CustomRules      string            `json:"custom_rules"`
	Allowlist        string            `json:"allowlist"`
	BlocklistIDs     []int             `json:"blocklist_ids"`
	Blocklists       []Blocklist       `json:"blocklists"`
	ParentalSettings *ParentalSettings `json:"parental_settings"`
	Usage            ProfileUsage      `json:"usage"`
	Region           string            `json:"region"`
	RegionLabel      string            `json:"region_label"`
	DNS              DNSInfo           `json:"dns"`
	CreatedAt        string            `json:"created_at"`
}

type ParentalSettings struct {
	Ads                bool               `json:"ads"`
	Trackers           bool               `json:"trackers"`
	Malware            bool               `json:"malware"`
	Family             bool               `json:"family"`
	Categories         []string           `json:"categories"`
	Apps               []string           `json:"apps"`
	RecreationWindows  []RecreationWindow `json:"recreation_windows"`
	Timezone           string             `json:"timezone"`
	SafeSearch         bool               `json:"safesearch"`
	YouTubeRestricted  bool               `json:"youtube_restricted"`
	AllowTrackingLinks bool               `json:"allow_tracking_links"`
}

type RecreationWindow struct {
	Days  []int  `json:"days"`
	Start string `json:"start"`
	End   string `json:"end"`
}

type ProfileUsage struct {
	Period         string  `json:"period"`
	Queries        int     `json:"queries"`
	Quota          int     `json:"quota"`
	Unlimited      bool    `json:"unlimited"`
	Percent        float64 `json:"percent"`
	Level          int     `json:"level"`
	ProfileQueries int     `json:"profile_queries"`
}

type DNSInfo struct {
	DohURL      string `json:"doh_url"`
	DotHostname string `json:"dot_hostname"`
	DotZone     string `json:"dot_zone"`
	PlainIP     string `json:"plain_ip"`
}

type Blocklist struct {
	ID              int    `json:"id"`
	Slug            string `json:"slug"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	Category        string `json:"category"`
	Entries         int    `json:"entries"`
	SourceUpdatedAt string `json:"source_updated_at"`
	GroupKey        string `json:"group_key"`
	SortOrder       int    `json:"sort_order"`
	IsDefault       bool   `json:"is_default"`
}

type LogRow struct {
	ID            int64  `json:"id"`
	Domain        string `json:"domain"`
	Qtype         string `json:"qtype"`
	Action        string `json:"action"`
	Reason        string `json:"reason"`
	BlocklistID   *int64 `json:"blocklist_id"`
	BlocklistName string `json:"blocklist_name"`
	ClientIP      string `json:"client_ip"`
	CreatedAt     string `json:"created_at"`
}

type LogsResponse struct {
	Data           []LogRow `json:"data"`
	RetentionDays  int      `json:"retention_days"`
	LoggingEnabled bool     `json:"logging_enabled"`
}

type ClearLogsResponse struct {
	Cleared             bool   `json:"cleared"`
	QueryLogsDeleted    int    `json:"query_logs_deleted"`
	BlockReasonsDeleted int    `json:"block_reasons_deleted"`
	ClearedAt           string `json:"cleared_at"`
}

type BlockReasonRow struct {
	Key         string  `json:"key"`
	Label       string  `json:"label"`
	Reason      string  `json:"reason"`
	BlocklistID *int64  `json:"blocklist_id"`
	Count       int     `json:"count"`
	Percent     float64 `json:"percent"`
}

type BlockReasonsResponse struct {
	Data           []BlockReasonRow `json:"data"`
	TotalBlocked   int              `json:"total_blocked"`
	WindowDays     int              `json:"window_days"`
	LoggingEnabled bool             `json:"logging_enabled"`
}

type TopDomainRow struct {
	Domain   string  `json:"domain"`
	Requests int     `json:"requests"`
	Percent  float64 `json:"percent"`
}

type TopDomainsResponse struct {
	Data       []TopDomainRow `json:"data"`
	Total      int            `json:"total"`
	WindowDays int            `json:"window_days"`
}

type DeviceStart struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURL string `json:"verification_url"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

type DevicePending struct {
	ClientName string `json:"client_name"`
	Status     string `json:"status"`
	Scope      string `json:"scope"`
	ExpiresAt  string `json:"expires_at"`
}

type DeviceTokenResponse struct {
	Token string `json:"token"`
	User  User   `json:"user"`
}
