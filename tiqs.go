package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	tiqsBaseURL   = "https://api.tiqs.in/oms"
	tiqsTokenFile = "tiqs.json"
)

// TiqsTokenFile is the structure saved to tiqs.json.
type TiqsTokenFile struct {
	Token           string `json:"token"`
	Session         string `json:"session"`
	InstrumentToken string `json:"instrumentToken"`
}

// GetTiqsCredentialsFromFile reads auth credentials from tiqs.json.
func GetTiqsCredentialsFromFile() (token, session, instrumentToken string, ok bool) {
	data, err := os.ReadFile(tiqsTokenFile)
	if err != nil {
		return "", "", "", false
	}
	var tf TiqsTokenFile
	if err := json.Unmarshal(data, &tf); err != nil {
		return "", "", "", false
	}
	if tf.Token == "" || tf.Session == "" {
		return "", "", "", false
	}
	instrumentToken = tf.InstrumentToken
	if instrumentToken == "" {
		instrumentToken = "14366"
	}
	return tf.Token, tf.Session, instrumentToken, true
}

// TiqsOrderParams holds parameters for placing an order via Tiqs API.
type TiqsOrderParams struct {
	Exchange        string
	Symbol          string
	InstrumentToken string
	TransactionType string // BUY, SELL
	OrderType       string // MARKET, LIMIT
	Product         string // MIS, CNC, NRML
	Validity        string
	Quantity        int
	Price           string // rupees as string; empty for MARKET
}

type tiqsOrderRequest struct {
	Exchange        string `json:"exchange"`
	Token           string `json:"token"`
	Quantity        string `json:"quantity"`
	DisclosedQty    string `json:"disclosedQty"`
	Product         string `json:"product"`
	TransactionType string `json:"transactionType"`
	Order           string `json:"order"`
	Price           string `json:"price"`
	Validity        string `json:"validity"`
	AMO             bool   `json:"amo"`
	TriggerPrice    string `json:"triggerPrice"`
	Tags            string `json:"tags"`
	Symbol          string `json:"symbol"`
}

type tiqsPlaceOrderResponse struct {
	Status string `json:"status"`
	Data   struct {
		OrderNo     string `json:"orderNo"`
		RequestTime string `json:"requestTime"`
	} `json:"data"`
	Message string `json:"message"`
}

type tiqsOrderDetail struct {
	ID              string `json:"id"`
	ExchangeOrderID string `json:"exchangeOrderID"`
	OrderStatus     string `json:"orderStatus"`
	ReportType      string `json:"reportType"`
}

type tiqsOrderDetailsResponse struct {
	Status string            `json:"status"`
	Data   []tiqsOrderDetail `json:"data"`
	Message string           `json:"message"`
}

func toTiqsProduct(product string) string {
	switch strings.ToUpper(product) {
	case "MIS":
		return "I"
	case "CNC":
		return "C"
	case "NRML":
		return "M"
	default:
		return "I"
	}
}

func toTiqsTransactionType(transactionType string) string {
	switch strings.ToUpper(transactionType) {
	case "BUY":
		return "B"
	case "SELL":
		return "S"
	default:
		return "B"
	}
}

func toTiqsOrderType(orderType string) string {
	switch strings.ToUpper(orderType) {
	case "MARKET":
		return "MKT"
	case "LIMIT":
		return "LMT"
	default:
		return "LMT"
	}
}

func toTiqsPrice(priceStr string) string {
	if priceStr == "" {
		return "0"
	}
	f, err := strconv.ParseFloat(priceStr, 64)
	if err != nil || f <= 0 {
		return "0"
	}
	if f == float64(int64(f)) {
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func tiqsHTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

func setTiqsHeaders(req *http.Request, token, session string) {
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("token", token)
	req.Header.Set("session", session)
	req.Header.Set("Origin", "https://app.tiqs.in")
	req.Header.Set("Referer", "https://app.tiqs.in/")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36")
}

// PlaceTiqsOrder places a regular order via Tiqs API and returns the order number.
func PlaceTiqsOrder(token, session string, p TiqsOrderParams) (orderID string, err error) {
	if token == "" || session == "" {
		return "", fmt.Errorf("tiqs: token and session required")
	}
	if p.Symbol == "" || p.Exchange == "" || p.InstrumentToken == "" {
		return "", fmt.Errorf("tiqs: symbol, exchange and instrumentToken required")
	}

	validity := p.Validity
	if validity == "" {
		validity = "DAY"
	}

	reqBody := tiqsOrderRequest{
		Exchange:        p.Exchange,
		Token:           p.InstrumentToken,
		Quantity:        strconv.Itoa(p.Quantity),
		DisclosedQty:    "0",
		Product:         toTiqsProduct(p.Product),
		TransactionType: toTiqsTransactionType(p.TransactionType),
		Order:           toTiqsOrderType(p.OrderType),
		Price:           toTiqsPrice(p.Price),
		Validity:        validity,
		AMO:             false,
		TriggerPrice:    "0",
		Tags:            "",
		Symbol:          p.Symbol,
	}

	body, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("tiqs: marshal request: %w", err)
	}

	req, err := http.NewRequest("POST", tiqsBaseURL+"/order/regular", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("tiqs: create request: %w", err)
	}
	setTiqsHeaders(req, token, session)

	resp, err := tiqsHTTPClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("tiqs: send request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("tiqs: read response: %w", err)
	}

	var result tiqsPlaceOrderResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", fmt.Errorf("tiqs: parse response: %w (body: %s)", err, string(respBody))
	}
	if result.Data.OrderNo != "" && strings.EqualFold(result.Status, "success") {
		return result.Data.OrderNo, nil
	}

	msg := result.Message
	if msg == "" {
		msg = string(respBody)
	}
	return "", fmt.Errorf("tiqs: order failed (HTTP %d): %s", resp.StatusCode, msg)
}

// GetTiqsOrderExchangeID fetches order details and returns the exchange order ID.
func GetTiqsOrderExchangeID(token, session, orderID string) (exchangeOrderID string, err error) {
	if token == "" || session == "" || orderID == "" {
		return "", fmt.Errorf("tiqs: token, session and orderID required")
	}

	req, err := http.NewRequest("GET", tiqsBaseURL+"/order/"+orderID, nil)
	if err != nil {
		return "", fmt.Errorf("tiqs: create request: %w", err)
	}
	setTiqsHeaders(req, token, session)

	resp, err := tiqsHTTPClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("tiqs: send request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("tiqs: read response: %w", err)
	}

	var result tiqsOrderDetailsResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", fmt.Errorf("tiqs: parse response: %w (body: %s)", err, string(respBody))
	}
	if !strings.EqualFold(result.Status, "success") {
		return "", fmt.Errorf("tiqs: get order failed: %s", string(respBody))
	}

	for i := len(result.Data) - 1; i >= 0; i-- {
		ex := strings.TrimSpace(result.Data[i].ExchangeOrderID)
		if ex != "" && ex != "0" {
			return ex, nil
		}
	}
	return "", nil
}
