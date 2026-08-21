package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
)

const (
	dhanBaseURL   = "https://api.dhan.co/v2"
	dhanAuthURL   = "https://auth.dhan.co/app/generateAccessToken"
)

// DhanOrderRequest is the JSON body for Dhan place order API.
// API docs: price required float; disclosedQuantity int; triggerPrice/boProfitValue/boStopLossValue float when applicable.
type DhanOrderRequest struct {
	DhanClientId      string  `json:"dhanClientId"`
	CorrelationId     string  `json:"correlationId"`
	TransactionType   string  `json:"transactionType"`
	ExchangeSegment   string  `json:"exchangeSegment"`
	ProductType       string  `json:"productType"`
	OrderType         string  `json:"orderType"`
	Validity          string  `json:"validity"`
	SecurityId        string  `json:"securityId"`
	Quantity          int     `json:"quantity"`
	DisclosedQuantity int     `json:"disclosedQuantity"`
	Price             float64 `json:"price"`
	TriggerPrice      float64 `json:"triggerPrice"`
	AfterMarketOrder  bool    `json:"afterMarketOrder"`
	AmoTime           string  `json:"amoTime,omitempty"`
	BoProfitValue     float64 `json:"boProfitValue"`
	BoStopLossValue   float64 `json:"boStopLossValue"`
}

// DhanPlaceOrderResponse is the response from POST /orders.
type DhanPlaceOrderResponse struct {
	OrderId     string `json:"orderId"`
	OrderStatus string `json:"orderStatus"`
}

// dhanAuthResponse is the response from POST generateAccessToken.
type dhanAuthResponse struct {
	AccessToken string `json:"accessToken"`
	ExpiryTime  string `json:"expiryTime"`
}

// DhanTokenFile is the structure saved to dhan_<clientId>.json.
type DhanTokenFile struct {
	Token       string `json:"token"`
	ExpiryTime  string `json:"expiryTime"`
	DhanClientId string `json:"dhanClientId"`
}

const dhanTokenFilePrefix = "dhan_"

// GetDhanTokenFromFile reads the saved token for clientId. Returns (token, true) if file exists and token is not expired; otherwise ("", false).
func GetDhanTokenFromFile(dhanClientId string) (token string, ok bool) {
	if dhanClientId == "" {
		return "", false
	}
	fileName := dhanTokenFilePrefix + dhanClientId + ".json"
	data, err := os.ReadFile(fileName)
	if err != nil {
		return "", false
	}
	var tf DhanTokenFile
	if err := json.Unmarshal(data, &tf); err != nil {
		return "", false
	}
	if tf.Token == "" {
		return "", false
	}
	expiry, err := time.Parse(time.RFC3339, tf.ExpiryTime)
	if err != nil {
		expiry, err = time.Parse("2006-01-02T15:04:05.000", tf.ExpiryTime)
	}
	if err != nil || time.Now().Add(5*time.Minute).After(expiry) {
		return "", false
	}
	return tf.Token, true
}

// SaveDhanTokenToFile writes token and expiry to dhan_<clientId>.json.
func SaveDhanTokenToFile(dhanClientId, token, expiryTime string) error {
	if dhanClientId == "" || token == "" {
		return fmt.Errorf("dhan: clientId and token required to save")
	}
	fileName := dhanTokenFilePrefix + dhanClientId + ".json"
	tf := DhanTokenFile{Token: token, ExpiryTime: expiryTime, DhanClientId: dhanClientId}
	data, err := json.MarshalIndent(tf, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(fileName, data, 0600)
}

// GenerateDhanToken generates an access token via Dhan auth API using clientId, pin, and TOTP from totpSecret.
// Returns (token, expiryTime, nil) on success. ExpiryTime can be saved for reuse.
func GenerateDhanToken(dhanClientId, pin, totpSecret string) (token, expiryTime string, err error) {
	if dhanClientId == "" || pin == "" || totpSecret == "" {
		return "", "", fmt.Errorf("dhan: dhanClientId, pin and totpSecret required")
	}
	otp, err := totp.GenerateCode(totpSecret, time.Now())
	if err != nil {
		return "", "", fmt.Errorf("dhan: generate TOTP: %w", err)
	}
	params := url.Values{}
	params.Set("dhanClientId", dhanClientId)
	params.Set("pin", pin)
	params.Set("totp", otp)
	reqURL := dhanAuthURL + "?" + params.Encode()
	req, err := http.NewRequest("POST", reqURL, nil)
	if err != nil {
		return "", "", fmt.Errorf("dhan: create auth request: %w", err)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("dhan: auth request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("dhan: read auth response: %w", err)
	}
	var auth dhanAuthResponse
	if err := json.Unmarshal(body, &auth); err != nil {
		return "", "", fmt.Errorf("dhan: parse auth response: %w (body: %s)", err, string(body))
	}
	if auth.AccessToken == "" {
		return "", "", fmt.Errorf("dhan: no accessToken in response (HTTP %d): %s", resp.StatusCode, string(body))
	}
	return auth.AccessToken, auth.ExpiryTime, nil
}

// RefreshDhanToken deletes any cached token and generates a fresh one.
func RefreshDhanToken(dhanClientId, pin, totpSecret string) (token string, err error) {
	_ = os.Remove(dhanTokenFilePrefix + dhanClientId + ".json")
	token, expiry, err := GenerateDhanToken(dhanClientId, pin, totpSecret)
	if err != nil {
		return "", err
	}
	if err := SaveDhanTokenToFile(dhanClientId, token, expiry); err != nil {
		return token, fmt.Errorf("dhan: save refreshed token: %w", err)
	}
	return token, nil
}

func isDhanInvalidToken(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "Invalid Token") || strings.Contains(msg, "DH-906")
}

// DhanOrderParams holds parameters for placing an order (aligned with Zerodha/Arrow for same order).
type DhanOrderParams struct {
	DhanClientId      string
	SecurityId        string // Dhan instrument securityId (e.g. for IDEA)
	TransactionType   string // BUY, SELL
	ExchangeSegment   string // NSE_EQ, BSE_EQ
	ProductType       string // INTRADAY (= MIS), CNC, etc.
	OrderType         string // MARKET, LIMIT
	Validity          string // DAY, IOC
	Quantity          int
	Price             string // for LIMIT; empty for MARKET
	DisclosedQuantity string
}

// PlaceDhanOrder places an order via Dhan API. Token is valid 30 days; no login needed.
func PlaceDhanOrder(token string, p DhanOrderParams) (orderID string, err error) {
	if token == "" || p.DhanClientId == "" || p.SecurityId == "" {
		return "", fmt.Errorf("dhan: token, dhanClientId and securityId required")
	}
	// correlationId: max 30 chars, allowed [a-zA-Z0-9 _-]
	correlationId := fmt.Sprintf("goa-%d", time.Now().UnixNano()%1000000000)
	if len(correlationId) > 30 {
		correlationId = correlationId[:30]
	}
	price := 0.0
	if p.Price != "" {
		price, _ = strconv.ParseFloat(p.Price, 64)
	}
	disclosedQty := 0
	if p.DisclosedQuantity != "" {
		disclosedQty, _ = strconv.Atoi(p.DisclosedQuantity)
	}
	reqBody := DhanOrderRequest{
		DhanClientId:      p.DhanClientId,
		CorrelationId:     correlationId,
		TransactionType:   p.TransactionType,
		ExchangeSegment:   p.ExchangeSegment,
		ProductType:       p.ProductType,
		OrderType:         p.OrderType,
		Validity:          p.Validity,
		SecurityId:        p.SecurityId,
		Quantity:          p.Quantity,
		DisclosedQuantity: disclosedQty,
		Price:             price,
		TriggerPrice:      0,
		AfterMarketOrder:  false,
		BoProfitValue:     0,
		BoStopLossValue:   0,
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("dhan: marshal request: %w", err)
	}

	req, err := http.NewRequest("POST", dhanBaseURL+"/orders", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("dhan: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("access-token", token)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("dhan: send request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("dhan: read response: %w", err)
	}

	var result DhanPlaceOrderResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", fmt.Errorf("dhan: parse response: %w (body: %s)", err, string(respBody))
	}
	if result.OrderId == "" || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Try to extract error message from common API shapes
		var errResp struct {
			Message string `json:"message"`
			Error   string `json:"error"`
			Reason  string `json:"reason"`
			Status  string `json:"status"`
		}
		_ = json.Unmarshal(respBody, &errResp)
		msg := errResp.Message
		if msg == "" {
			msg = errResp.Error
		}
		if msg == "" {
			msg = errResp.Reason
		}
		if msg == "" && errResp.Status != "" {
			msg = "status: " + errResp.Status
		}
		if msg == "" {
			msg = string(respBody)
		}
		return "", fmt.Errorf("dhan: order failed (HTTP %d): %s", resp.StatusCode, msg)
	}
	return result.OrderId, nil
}

// DhanOrderDetails is the response from GET /orders/{order-id} (may include exchangeOrderId when at exchange).
type DhanOrderDetails struct {
	OrderId         string `json:"orderId"`
	ExchangeOrderId string `json:"exchangeOrderId"`
	ExchangeOrderID string `json:"exchange_order_id"` // alternate snake_case
	OrderStatus     string `json:"orderStatus"`
	ExchangeTime    string `json:"exchangeTime"`
}

// DhanTradeEntry has exchangeOrderId from GET /trades or /trades/{order-id}.
type DhanTradeEntry struct {
	OrderId         string `json:"orderId"`
	ExchangeOrderId string `json:"exchangeOrderId"`
}

// getDhanOrderByID fetches order details from GET /orders/{order-id}.
func getDhanOrderByID(token, orderID string) (*DhanOrderDetails, error) {
	if token == "" || orderID == "" {
		return nil, fmt.Errorf("dhan: token and orderID required")
	}
	req, err := http.NewRequest("GET", dhanBaseURL+"/orders/"+orderID, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("access-token", token)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var order DhanOrderDetails
	if err := json.Unmarshal(body, &order); err != nil {
		return nil, err
	}
	return &order, nil
}

// getDhanTradeByOrderID fetches trade(s) from GET /trades/{order-id}.
func getDhanTradeByOrderID(token, orderID string) (exchangeOrderID string, err error) {
	req, err := http.NewRequest("GET", dhanBaseURL+"/trades/"+orderID, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("access-token", token)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	var trades []DhanTradeEntry
	if err := json.Unmarshal(body, &trades); err != nil {
		var single DhanTradeEntry
		if err2 := json.Unmarshal(body, &single); err2 != nil {
			return "", err
		}
		return single.ExchangeOrderId, nil
	}
	if len(trades) == 0 {
		return "", nil
	}
	return trades[0].ExchangeOrderId, nil
}

// getDhanOrderBook fetches GET /orders (order book) and finds the order by orderID.
func getDhanOrderBook(token, orderID string) (exchangeOrderID string, err error) {
	req, err := http.NewRequest("GET", dhanBaseURL+"/orders", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("access-token", token)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	var orders []DhanOrderDetails
	if err := json.Unmarshal(body, &orders); err != nil {
		return "", err
	}
	for _, o := range orders {
		if o.OrderId == orderID {
			if o.ExchangeOrderId != "" {
				return o.ExchangeOrderId, nil
			}
			if o.ExchangeOrderID != "" {
				return o.ExchangeOrderID, nil
			}
			return "", nil
		}
	}
	return "", nil
}

// GetDhanOrderExchangeID returns exchange order ID: tries GET /orders/{id}, then GET /trades/{id}, then GET /orders (book).
func GetDhanOrderExchangeID(token, orderID string) (exchangeOrderID string, err error) {
	if token == "" || orderID == "" {
		return "", fmt.Errorf("dhan: token and orderID required")
	}
	order, err := getDhanOrderByID(token, orderID)
	if err == nil && order != nil {
		if order.ExchangeOrderId != "" {
			return order.ExchangeOrderId, nil
		}
		if order.ExchangeOrderID != "" {
			return order.ExchangeOrderID, nil
		}
	}
	exchangeOrderID, err = getDhanTradeByOrderID(token, orderID)
	if err == nil && exchangeOrderID != "" {
		return exchangeOrderID, nil
	}
	return getDhanOrderBook(token, orderID)
}
