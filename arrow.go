package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Abhi13027/go-arrow/arrow"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/valyala/fasthttp"
)

var arrowHTTPClient = &fasthttp.Client{
	MaxConnsPerHost:               512,
	MaxIdleConnDuration:           60 * time.Second,
	DisableHeaderNamesNormalizing: true,
	DisablePathNormalizing:        true,
	NoDefaultUserAgentHeader:      true,
}

type arrowTokenFile struct {
	Date  string `json:"date"`
	Token string `json:"token"`
}

// GetArrowTokenFromFile returns a cached Arrow token saved for today.
func GetArrowTokenFromFile(userID string) (token string, ok bool) {
	if userID == "" {
		return "", false
	}
	data, err := os.ReadFile(userID + ".json")
	if err != nil {
		return "", false
	}
	var tf arrowTokenFile
	if err := json.Unmarshal(data, &tf); err != nil {
		var legacy struct {
			Token string `json:"token"`
		}
		if err2 := json.Unmarshal(data, &legacy); err2 != nil || legacy.Token == "" {
			return "", false
		}
		return legacy.Token, true
	}
	today := time.Now().Format("2006-01-02")
	if tf.Date != "" && tf.Date != today {
		return "", false
	}
	if tf.Token == "" {
		return "", false
	}
	return tf.Token, true
}

// SaveArrowTokenToFile persists the Arrow token for reuse.
func SaveArrowTokenToFile(userID, token string) error {
	if userID == "" || token == "" {
		return fmt.Errorf("arrow: userID and token required")
	}
	tf := arrowTokenFile{
		Date:  time.Now().Format("2006-01-02"),
		Token: token,
	}
	data, err := json.MarshalIndent(tf, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(userID+".json", data, 0600)
}

type arrowAPIError struct {
	Status    string `json:"status"`
	Message   string `json:"message"`
	ErrorCode int    `json:"errorCode"`
}

func (e arrowAPIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Status != "" {
		return e.Status
	}
	return "unknown arrow API error"
}

func parseArrowError(body []byte) error {
	var apiErr arrowAPIError
	if err := json.Unmarshal(body, &apiErr); err != nil {
		return fmt.Errorf("unexpected response: %s", truncateBody(body, 200))
	}
	if apiErr.Status == "success" || apiErr.Status == "" {
		return nil
	}
	return apiErr
}

func truncateBody(body []byte, max int) string {
	s := strings.TrimSpace(string(body))
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func arrowPost(postURL string, payload []byte) ([]byte, error) {
	req, err := http.NewRequest("POST", postURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// ArrowAutoLogin runs the Arrow login flow with explicit status checks at each step.
func ArrowAutoLogin(client *arrow.Client, username, password, totpSecret string) error {
	appID := client.Config.AppID

	loginPayload := fmt.Sprintf(`{
		"userID": "%s",
		"password": "%s",
		"captchaValue": "",
		"captchaID": null,
		"appID": "%s",
		"isAppLogin": true
	}`, username, password, appID)

	resp, err := arrowPost("https://api.arrow.trade/auth/app/login", []byte(loginPayload))
	if err != nil {
		return fmt.Errorf("login request: %w", err)
	}
	if err := parseArrowError(resp); err != nil {
		return fmt.Errorf("login: %w", err)
	}

	var loginResp struct {
		Data struct {
			RequestID string `json:"requestId"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp, &loginResp); err != nil {
		return fmt.Errorf("login parse: %w", err)
	}
	if loginResp.Data.RequestID == "" {
		return fmt.Errorf("login: missing requestId in response")
	}

	passcode, err := totp.GenerateCodeCustom(
		totpSecret,
		time.Now(),
		totp.ValidateOpts{Period: 30, Skew: 1, Digits: 6, Algorithm: otp.AlgorithmSHA1},
	)
	if err != nil {
		return fmt.Errorf("TOTP: %w", err)
	}

	totpPayload := fmt.Sprintf(`{
		"code": "%s",
		"requestId": "%s",
		"userID": "%s"
	}`, passcode, loginResp.Data.RequestID, username)

	resp, err = arrowPost("https://edge.arrow.trade/auth/validate-2fa", []byte(totpPayload))
	if err != nil {
		return fmt.Errorf("2FA request: %w", err)
	}
	if err := parseArrowError(resp); err != nil {
		return fmt.Errorf("2FA: %w", err)
	}

	var totpResp struct {
		Data struct {
			RedirectURL string `json:"redirectUrl"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp, &totpResp); err != nil {
		return fmt.Errorf("2FA parse: %w", err)
	}

	parsedURL, err := url.Parse(totpResp.Data.RedirectURL)
	if err != nil {
		return fmt.Errorf("redirect parse: %w", err)
	}
	requestToken := parsedURL.Query().Get("request-token")
	if requestToken == "" {
		return fmt.Errorf("2FA: missing request-token in redirect URL")
	}

	token, err := client.Authenticate(requestToken)
	if err != nil {
		return err
	}
	client.SetToken(token)
	return nil
}

func arrowRequest(client *arrow.Client, method, endpoint string, payload []byte) ([]byte, error) {
	if !strings.HasPrefix(endpoint, "/") {
		endpoint = "/" + endpoint
	}
	reqURL := client.Config.BaseURL + endpoint

	req := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(req)
	resp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(resp)

	req.SetRequestURI(reqURL)
	req.Header.Set("appId", client.Config.AppID)
	req.Header.Set("token", client.Config.Token)

	if method == "POST" {
		req.Header.SetMethod("POST")
		req.Header.Set("Content-Type", "application/json")
		req.SetBody(payload)
	} else {
		req.Header.SetMethod("GET")
	}

	if err := client.HTTPClient.Do(req, resp); err != nil {
		return nil, err
	}
	return append([]byte(nil), resp.Body()...), nil
}

// ConfigureArrowClient tunes the Arrow SDK client for low-latency keep-alive requests.
func ConfigureArrowClient(client *arrow.Client) {
	client.HTTPClient = arrowHTTPClient
}

// WarmupArrowConnection establishes TCP/TLS to edge.arrow.trade before timed order placement.
func WarmupArrowConnection(client *arrow.Client) {
	_, _ = arrowRequest(client, "GET", "/user/limits", nil)
}

func arrowPlaceOrder(client *arrow.Client, endpoint string, payload []byte) (orderNo string, err error) {
	resp, err := arrowRequest(client, "POST", endpoint, payload)
	if err != nil {
		return "", err
	}
	return parseArrowPlaceOrderResponse(resp)
}

func parseArrowPlaceOrderResponse(resp []byte) (string, error) {
	var result arrowPlaceOrderResponse
	if err := json.Unmarshal(resp, &result); err != nil {
		return "", fmt.Errorf("parse response: %w", err)
	}
	if result.Status != "success" {
		msg := result.Message
		if msg == "" {
			msg = truncateBody(resp, 200)
		}
		return "", fmt.Errorf("order failed: %s", msg)
	}
	if result.Data.OrderNo == "" {
		return "", fmt.Errorf("order failed: missing orderNo")
	}
	return result.Data.OrderNo, nil
}

type arrowPlaceOrderResponse struct {
	Status    string `json:"status"`
	Message   string `json:"message"`
	ErrorCode any    `json:"errorCode"`
	Data      struct {
		OrderNo string `json:"orderNo"`
	} `json:"data"`
}

// PlaceArrowOrder places an order without the SDK's brittle errorCode unmarshaling.
func PlaceArrowOrder(client *arrow.Client, orderType string, order arrow.OrderRequest) (orderNo string, err error) {
	payload, err := json.Marshal(order)
	if err != nil {
		return "", err
	}
	return PlaceArrowOrderPayload(client, orderType, payload)
}

// PlaceArrowOrderPayload places an order using a pre-marshaled JSON body (avoids marshal in hot path).
func PlaceArrowOrderPayload(client *arrow.Client, orderType string, payload []byte) (orderNo string, err error) {
	endpoint := "/order/" + strings.TrimPrefix(orderType, "/")
	return arrowPlaceOrder(client, endpoint, payload)
}

// GetArrowOrderExchangeID fetches the exchange order ID for a placed Arrow order.
func GetArrowOrderExchangeID(client *arrow.Client, orderNo string) (string, error) {
	resp, err := arrowRequest(client, "GET", "/order/"+orderNo, nil)
	if err != nil {
		return "", err
	}
	var result struct {
		Status string `json:"status"`
		Data   []struct {
			ExchangeOrderID string `json:"exchangeOrderID"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp, &result); err != nil {
		return "", fmt.Errorf("parse response: %w", err)
	}
	// Order detail payloads can be large (many status updates); use the latest entry with an ID.
	var exchangeID string
	for _, entry := range result.Data {
		if entry.ExchangeOrderID != "" && isValidExchangeOrderID(entry.ExchangeOrderID) {
			exchangeID = entry.ExchangeOrderID
		}
	}
	return exchangeID, nil
}
