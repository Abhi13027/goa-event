package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
)

// API endpoints
var (
	BASE_URL_LOGIN = "https://kite.zerodha.com/api/login"

	SUCCESS = 1
	ERROR   = -1
)

type LoginResponse struct {
	Status string `json:"status"`
	Data   struct {
		UserID    string `json:"user_id"`
		RequestID string `json:"request_id"`
	} `json:"data"`
}

type twoFAResponse struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

type zerodhaAuthVerifyResponse struct {
	Status string `json:"status"`
	Data   *struct {
		UserType      string   `json:"user_type"`
		Email         string   `json:"email"`
		UserName      string   `json:"user_name"`
		UserShortname string   `json:"user_shortname"`
		Broker        string   `json:"broker"`
		Exchanges     []string `json:"exchanges"`
		Products      []string `json:"products"`
		OrderTypes    []string `json:"order_types"`
		AvatarURL     string   `json:"avatar_url"`
		UserID        string   `json:"user_id"`
		ApiKey        string   `json:"api_key"`
		AccessToken   string   `json:"access_token"`
		PublicToken   string   `json:"public_token"`
		EncToken      string   `json:"enctoken"`
		RefreshToken  string   `json:"refresh_token"`
		Silo          string   `json:"silo"`
		LoginTime     string   `json:"login_time"`
		Meta          *struct {
			DematConsent string `json:"demat_consent"`
		} `json:"meta"`
	} `json:"data,omitempty"`
	Error *struct {
		ErrorType string `json:"error_type"`
	} `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

// TokenFile is the structure of the saved token JSON (userID.json).
type TokenFile struct {
	Date   string `json:"Date"`
	ApiKey string `json:"apiKey"`
	Name   string `json:"name"`
	Token  string `json:"token"`
	UserID string `json:"userID"`
}

// GetTokenForToday reads the token file for userID. If the file exists and Date is today, returns (token, apiKey, true). Otherwise returns ("", "", false).
func GetTokenForToday(userID string) (token, apiKey string, ok bool) {
	today := time.Now().Format("2006-01-02")
	fileName := userID + ".json"
	data, err := os.ReadFile(fileName)
	if err != nil {
		return "", "", false
	}
	var tf TokenFile
	if err := json.Unmarshal(data, &tf); err != nil {
		return "", "", false
	}
	if tf.Date != today || tf.Token == "" || tf.ApiKey == "" {
		return "", "", false
	}
	return tf.Token, tf.ApiKey, true
}

// ZerodhaAutoLogin runs the full login flow: login → TOTP 2FA → connect → access token.
// Uses a client with cookie jar so session persists. Returns status, access token, and user name.
// totpOffsetSec: optional seconds to add to current time for TOTP (use if system clock is behind Zerodha's; try 30 or -30 if you get Invalid TOTP).
func ZerodhaAutoLogin(userID, password, apiKey, apiSecret, totpSecret string, totpOffsetSec int) (int, string, string) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		log.Printf("Cookie jar error: %v", err)
		return ERROR, "", ""
	}
	client := &http.Client{Jar: jar}

	// 1) Login with user/password
	status, requestID := doLogin(client, userID, password)
	if status != SUCCESS || requestID == "" {
		return ERROR, "", ""
	}

	// 2) Generate TOTP and perform 2FA
	status, totpCode := generateTOTP(totpSecret)
	if status != SUCCESS {
		return ERROR, "", ""
	}

	status, _, cookies := performTwoFA(client, userID, requestID, totpCode)
	if status != SUCCESS || cookies == nil {
		return ERROR, "", ""
	}

	// 3) Get request token via connect flow (may need to follow redirects)
	status, redirectURL := getRequestTokenWithSession(apiKey, cookies)
	if status != SUCCESS || redirectURL == "" {
		return ERROR, "", ""
	}

	// Resolve relative redirect URL
	if strings.HasPrefix(redirectURL, "/") {
		redirectURL = "https://kite.zerodha.com" + redirectURL
	}

	status, finalURL := followConnectFinishURL(redirectURL, cookies)
	if status != SUCCESS || finalURL == "" {
		return ERROR, "", ""
	}

	requestToken, err := extractRequestToken(finalURL)
	if err != nil {
		log.Printf("Extract request token: %v", err)
		return ERROR, "", ""
	}

	// 4) Exchange request token for access token
	userName, accessToken, err := getAccessToken(apiKey, apiSecret, requestToken)
	if err != nil {
		log.Printf("Get access token: %v", err)
		return ERROR, "", ""
	}

	// Optionally write to file
	if err := writeDataToFile(apiKey, userID, userName, accessToken); err != nil {
		log.Printf("Write token file: %v", err)
	}

	return SUCCESS, accessToken, userName
}

func doLogin(client *http.Client, userID, password string) (int, string) {
	form := url.Values{}
	form.Set("user_id", userID)
	form.Set("password", password)
	form.Set("type", "user_id")

	req, err := http.NewRequest("POST", BASE_URL_LOGIN, bytes.NewBufferString(form.Encode()))
	if err != nil {
		log.Printf("Login request creation error: %v", err)
		return ERROR, ""
	}

	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", "https://kite.zerodha.com/")
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := client.Do(req)
	if err != nil {
		log.Printf("Login request error: %v", err)
		return ERROR, ""
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Printf("Error reading login response: %v", err)
		return ERROR, ""
	}

	var result LoginResponse
	if err := json.Unmarshal(body, &result); err != nil {
		log.Printf("Error unmarshalling login response: %v", err)
		return ERROR, ""
	}

	if result.Status != "success" {
		log.Printf("Login failed with status: %v", result.Status)
		return ERROR, ""
	}

	return SUCCESS, result.Data.RequestID
}

// generateTOTP generates a Time-based One-Time Password using the provided secret.
func generateTOTP(secret string) (int, string) {
	totpCode, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		log.Printf("Error generating TOTP: %v", err)
		return ERROR, err.Error()
	}
	return SUCCESS, totpCode
}

// performTwoFA performs two-factor authentication using TOTP and returns the session cookies.
func performTwoFA(client *http.Client, userID, requestID, twofaValue string) (int, string, []*http.Cookie) {
	form := url.Values{}
	form.Set("user_id", userID)
	form.Set("request_id", requestID)
	form.Set("twofa_value", twofaValue)
	form.Set("twofa_type", "totp")

	req, err := http.NewRequest("POST", "https://kite.zerodha.com/api/twofa", bytes.NewBufferString(form.Encode()))
	if err != nil {
		log.Printf("2FA request error: %v", err)
		return ERROR, "", nil
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://kite.zerodha.com")
	req.Header.Set("Referer", "https://kite.zerodha.com/")
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := client.Do(req)
	if err != nil {
		log.Printf("2FA response error: %v", err)
		return ERROR, "", nil
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Printf("Error reading 2FA response: %v", err)
		return ERROR, "", nil
	}

	var twoFA twoFAResponse
	if err := json.Unmarshal(body, &twoFA); err != nil {
		log.Printf("Error parsing 2FA response: %v", err)
		return ERROR, "", nil
	}
	if twoFA.Status != "success" {
		log.Printf("2FA failed: %s", twoFA.Message)
		if strings.Contains(twoFA.Message, "TOTP") {
			log.Printf("Tip: Check system time is in sync (NTP) and ZERODHA_TOTP_SECRET is correct (base32 from Kite → API credentials).")
		}
		return ERROR, "", nil
	}

	u, _ := url.Parse("https://kite.zerodha.com")
	cookies := client.Jar.Cookies(u)

	for _, c := range cookies {
		if c.Name == "kf_session" {
			return SUCCESS, c.Value, cookies
		}
	}

	return ERROR, "", nil
}

// getRequestTokenWithSession gets the request token from the redirect URL using session cookies.
func getRequestTokenWithSession(apiKey string, cookies []*http.Cookie) (int, string) {
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Stop at redirect
		},
	}

	req, err := http.NewRequest("GET", "https://kite.zerodha.com/connect/login?v=3&api_key="+apiKey, nil)
	if err != nil {
		log.Printf("Redirect request error: %v", err)
		return ERROR, ""
	}

	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := client.Do(req)
	if err != nil {
		log.Printf("Redirect response error: %v", err)
		return ERROR, ""
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
		loc := resp.Header.Get("Location")
		return SUCCESS, loc
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Printf("Error reading unexpected response: %v", err)
		return ERROR, "redirect failed"
	}
	_ = body
	return ERROR, "redirect failed"
}

// followConnectFinishURL follows the final redirect URL to retrieve the request token.
func followConnectFinishURL(finishURL string, cookies []*http.Cookie) (int, string) {
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Stop at redirect
		},
	}

	req, err := http.NewRequest("GET", finishURL, nil)
	if err != nil {
		log.Printf("Connect finish request creation failed: %v", err)
		return ERROR, ""
	}

	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := client.Do(req)
	if err != nil {
		log.Printf("Connect finish request failed: %v", err)
		return ERROR, ""
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
		final := resp.Header.Get("Location")
		return SUCCESS, final
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Printf("Error reading connect finish response: %v", err)
		return ERROR, "No redirect"
	}
	_ = body
	return ERROR, "No redirect"
}

// extractRequestToken parses the URL and returns the request_token parameter.
func extractRequestToken(redirectURL string) (string, error) {
	parsedURL, err := url.Parse(redirectURL)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %v", err)
	}

	queryParams := parsedURL.Query()
	requestToken := queryParams.Get("request_token")

	if requestToken == "" {
		return "", fmt.Errorf("request_token not found in URL")
	}

	return requestToken, nil
}

// SHA256Hash generates the SHA-256 hash of a given string.
func SHA256Hash(input string) string {
	hash := sha256.New()
	hash.Write([]byte(input))
	return hex.EncodeToString(hash.Sum(nil))
}

// getAccessToken generates an access token for Zerodha broker using the request token.
func getAccessToken(apiKey, appSecret, requestToken string) (string, string, error) {
	url := "https://api.kite.trade/session/token"

	checksum := SHA256Hash(apiKey + requestToken + appSecret)
	payloadInString := fmt.Sprintf("api_key=%s&request_token=%s&checksum=%s", apiKey, requestToken, checksum)

	req, err := http.NewRequest("POST", url, strings.NewReader(payloadInString))
	if err != nil {
		return "", "", errors.New("error while creating request")
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Kite-Version", "3")

	client := http.DefaultClient

	resp, err := client.Do(req)
	if err != nil {
		return "", "", errors.New("error while sending request")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", errors.New("error while reading response body")
	}


	var authVerifyResp zerodhaAuthVerifyResponse
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&authVerifyResp); err != nil {
		return "", "", err
	}

	if resp.StatusCode != http.StatusOK {
		return "", "", errors.New("non-200 status code")
	}

	if authVerifyResp.Status != "success" {
		return "", "", errors.New("invalid response status")
	}

	if authVerifyResp.Data == nil {
		return "", "", errors.New("no data in response")
	}

	return authVerifyResp.Data.UserName, authVerifyResp.Data.AccessToken, nil
}

// writeDataToFile writes the access token data to a file named after the user ID.
func writeDataToFile(apiKey, userID, name, token string) error {
	today := time.Now().Format("2006-01-02")

	acstokenframe := map[string]string{
		"Date":   today,
		"apiKey": apiKey,
		"name":   name,
		"token":  token,
		"userID": userID,
	}

	fileName := userID + ".json"
	file, err := os.Create(fileName)
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	defer file.Close()

	jsonData, err := json.MarshalIndent(acstokenframe, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json: %w", err)
	}

	if _, err := file.Write(jsonData); err != nil {
		return fmt.Errorf("write file: %w", err)
	}
	return nil
}

// ZerodhaOrderParams holds parameters for placing a regular order via Kite API.
type ZerodhaOrderParams struct {
	Tradingsymbol     string // e.g. "ACC", "RELIANCE"
	Exchange          string // e.g. "NSE", "BSE"
	TransactionType   string // "BUY" or "SELL"
	OrderType         string // "MARKET", "LIMIT", "SL", "SL-M"
	Quantity          int    // number of shares/units
	Product           string // "CNC", "MIS", "NRML", "MTF"
	Validity          string // "DAY", "IOC", or "TTL"
	Price             string // for LIMIT orders (optional)
	TriggerPrice      string // for SL/SL-M (optional)
	DisclosedQuantity string // optional
}

// PlaceZerodhaOrder places a regular order via Kite API and returns the order_id.
func PlaceZerodhaOrder(apiKey, accessToken string, p ZerodhaOrderParams) (orderID string, err error) {
	form := url.Values{}
	form.Set("tradingsymbol", p.Tradingsymbol)
	form.Set("exchange", p.Exchange)
	form.Set("transaction_type", p.TransactionType)
	form.Set("order_type", p.OrderType)
	form.Set("quantity", fmt.Sprintf("%d", p.Quantity))
	form.Set("product", p.Product)
	if p.Validity != "" {
		form.Set("validity", p.Validity)
	} else {
		form.Set("validity", "DAY")
	}
	if p.Price != "" {
		form.Set("price", p.Price)
	}
	if p.TriggerPrice != "" {
		form.Set("trigger_price", p.TriggerPrice)
	}
	if p.DisclosedQuantity != "" {
		form.Set("disclosed_quantity", p.DisclosedQuantity)
	}

	req, err := http.NewRequest("POST", "https://api.kite.trade/orders/regular", strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Kite-Version", "3")
	req.Header.Set("Authorization", "token "+apiKey+":"+accessToken)

	// Use a dedicated client to avoid connection pool contention when placing Zerodha + Arrow orders concurrently
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}

	var result struct {
		Status string `json:"status"`
		Data   struct {
			OrderID string `json:"order_id"`
		} `json:"data"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("parse response: %w", err)
	}
	if result.Status != "success" {
		return "", fmt.Errorf("order failed: %s", result.Message)
	}
	return result.Data.OrderID, nil
}

// GetZerodhaOrderExchangeID fetches order details by order_id and returns the exchange_order_id (from the latest state).
func GetZerodhaOrderExchangeID(apiKey, accessToken, orderID string) (exchangeOrderID string, err error) {
	if orderID == "" {
		return "", fmt.Errorf("order_id is required")
	}
	req, err := http.NewRequest("GET", "https://api.kite.trade/orders/"+orderID, nil)
	if err != nil {
		return "", fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("X-Kite-Version", "3")
	req.Header.Set("Authorization", "token "+apiKey+":"+accessToken)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}

	var result struct {
		Status string `json:"status"`
		Data   []struct {
			ExchangeOrderID interface{} `json:"exchange_order_id"` // can be null or string
		} `json:"data"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("parse response: %w", err)
	}
	if result.Status != "success" {
		return "", fmt.Errorf("get order failed: %s", result.Message)
	}
	if len(result.Data) == 0 {
		return "", nil
	}
	// Latest state is last in the history array
	last := result.Data[len(result.Data)-1]
	if last.ExchangeOrderID == nil {
		return "", nil
	}
	if s, ok := last.ExchangeOrderID.(string); ok {
		return s, nil
	}
	return fmt.Sprint(last.ExchangeOrderID), nil
}
