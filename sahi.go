package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	sahiBaseURL      = "https://web.sahi.com/api/orders/v1"
	sahiTokenFile    = "sahi.json"
	sahiClientID     = "Aaritya-Web"
	sahiAppVersion   = "244"
)

// SahiTokenFile is the structure saved to sahi.json.
type SahiTokenFile struct {
	Token        string `json:"token"`
	AppInstallID string `json:"appInstallId"`
}

// GetSahiTokenFromFile reads the bearer token from sahi.json.
func GetSahiTokenFromFile() (token, appInstallID string, ok bool) {
	data, err := os.ReadFile(sahiTokenFile)
	if err != nil {
		return "", "", false
	}
	var tf SahiTokenFile
	if err := json.Unmarshal(data, &tf); err != nil {
		return "", "", false
	}
	if tf.Token == "" {
		return "", "", false
	}
	appInstallID = tf.AppInstallID
	if appInstallID == "" {
		appInstallID = "7060c851-5fa1-49a8-8392-df54adcbd97c"
	}
	return tf.Token, appInstallID, true
}

// SahiOrderParams holds parameters for placing an order via Sahi API.
type SahiOrderParams struct {
	Exchange        string
	Symbol          string
	TransactionType string // BUY, SELL
	OrderType       string // MARKET, LIMIT
	Product         string // MIS, CNC, NRML
	Validity        string
	Quantity        int
	Price           string // for LIMIT; empty for MARKET
}

type sahiOrderRequest struct {
	ReqID          string   `json:"req_id"`
	ReqTime        int64    `json:"req_time"`
	ClientID       string   `json:"client_id"`
	Exchange       string   `json:"exchange"`
	Symbol         string   `json:"symbol"`
	Quantity       int      `json:"quantity"`
	DisclosedQty   int      `json:"disclosed_qty"`
	Price          uint64   `json:"price"`
	Product        string   `json:"product"`
	TxnType        string   `json:"txn_type"`
	OrderType      string   `json:"order_type"`
	Validity       string   `json:"validity"`
	Remarks        string   `json:"remarks"`
	TriggerPrice   *uint64  `json:"trigger_price"`
	EntryCondition *string  `json:"entry_condition"`
	StopLoss       *uint64  `json:"stop_loss"`
	TakeProfit     *uint64  `json:"take_profit"`
}

// SahiPlaceOrderResult holds IDs returned after placing an order.
type SahiPlaceOrderResult struct {
	OrderID         string
	ExchangeOrderID string
}

func newSahiReqID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func toSahiProduct(product string) string {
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

func toSahiTxnType(transactionType string) string {
	switch strings.ToUpper(transactionType) {
	case "BUY":
		return "B"
	case "SELL":
		return "S"
	default:
		return "B"
	}
}

func toSahiPrice(priceStr string) uint64 {
	if priceStr == "" {
		return 0
	}
	f, err := strconv.ParseFloat(priceStr, 64)
	if err != nil || f <= 0 {
		return 0
	}
	return uint64(math.Round(f * 100))
}

func toSahiOrderType(orderType string) string {
	switch strings.ToUpper(orderType) {
	case "MARKET":
		return "MKT"
	case "LIMIT":
		return "LMT"
	default:
		return "LMT"
	}
}

func sahiHTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

func setSahiHeaders(req *http.Request, token, appInstallID string) {
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://web.sahi.com")
	req.Header.Set("Referer", "https://web.sahi.com/")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36")
	req.Header.Set("x-app-install-id", appInstallID)
	req.Header.Set("x-app-version-code", sahiAppVersion)
	req.Header.Set("x-channel", "WEB")
	req.Header.Set("x-platform", "WEB")
}

// PlaceSahiOrder places an order via Sahi web API and returns broker + exchange order IDs when available.
func PlaceSahiOrder(token, appInstallID string, p SahiOrderParams) (SahiPlaceOrderResult, error) {
	if token == "" {
		return SahiPlaceOrderResult{}, fmt.Errorf("sahi: token required")
	}
	if p.Symbol == "" || p.Exchange == "" {
		return SahiPlaceOrderResult{}, fmt.Errorf("sahi: symbol and exchange required")
	}

	reqBody := sahiOrderRequest{
		ReqID:          newSahiReqID(),
		ReqTime:        time.Now().UnixMilli(),
		ClientID:       sahiClientID,
		Exchange:       p.Exchange,
		Symbol:         p.Symbol,
		Quantity:       p.Quantity,
		DisclosedQty:   0,
		Price:          toSahiPrice(p.Price),
		Product:        toSahiProduct(p.Product),
		TxnType:        toSahiTxnType(p.TransactionType),
		OrderType:      toSahiOrderType(p.OrderType),
		Validity:       p.Validity,
		Remarks:        "Order Place",
		TriggerPrice:   nil,
		EntryCondition: nil,
		StopLoss:       nil,
		TakeProfit:     nil,
	}
	if reqBody.Validity == "" {
		reqBody.Validity = "DAY"
	}

	body, err := json.Marshal(reqBody)
	if err != nil {
		return SahiPlaceOrderResult{}, fmt.Errorf("sahi: marshal request: %w", err)
	}

	req, err := http.NewRequest("POST", sahiBaseURL+"/orders", bytes.NewReader(body))
	if err != nil {
		return SahiPlaceOrderResult{}, fmt.Errorf("sahi: create request: %w", err)
	}
	setSahiHeaders(req, token, appInstallID)

	resp, err := sahiHTTPClient().Do(req)
	if err != nil {
		return SahiPlaceOrderResult{}, fmt.Errorf("sahi: send request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return SahiPlaceOrderResult{}, fmt.Errorf("sahi: read response: %w", err)
	}

	result := parseSahiOrderResponse(respBody)
	if result.OrderID != "" && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return result, nil
	}

	var errResp struct {
		Message string `json:"message"`
		Error   string `json:"error"`
		Reason  string `json:"reason"`
		Status  string `json:"status"`
		Code    string `json:"code"`
	}
	_ = json.Unmarshal(respBody, &errResp)
	msg := errResp.Message
	if msg == "" {
		msg = errResp.Error
	}
	if msg == "" {
		msg = errResp.Reason
	}
	if msg == "" && errResp.Code != "" {
		msg = errResp.Code
	}
	if msg == "" && errResp.Status != "" {
		msg = "status: " + errResp.Status
	}
	if msg == "" {
		msg = string(respBody)
	}
	return SahiPlaceOrderResult{}, fmt.Errorf("sahi: order failed (HTTP %d): %s", resp.StatusCode, msg)
}

func sahiJSONValue(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil && s != "" && s != "0" {
		return s
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		v := n.String()
		if v != "" && v != "0" {
			return v
		}
	}
	var i uint64
	if err := json.Unmarshal(raw, &i); err == nil && i != 0 {
		return strconv.FormatUint(i, 10)
	}
	return ""
}

func parseSahiOrderMaps(body []byte) []map[string]json.RawMessage {
	var shapes []map[string]json.RawMessage
	if err := json.Unmarshal(body, &shapes); err == nil && len(shapes) > 0 {
		return shapes
	}

	var single map[string]json.RawMessage
	if err := json.Unmarshal(body, &single); err != nil {
		return nil
	}

	candidates := []map[string]json.RawMessage{single}
	for _, key := range []string{"data", "orders"} {
		raw, ok := single[key]
		if !ok {
			continue
		}
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(raw, &nested); err == nil {
			candidates = append(candidates, nested)
		}
		var list []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &list); err == nil && len(list) > 0 {
			candidates = append(candidates, list...)
		}
	}
	return candidates
}

func parseSahiOrderResponse(body []byte) SahiPlaceOrderResult {
	orderKeys := []string{"order_id", "orderId", "order_no", "orderNo", "id"}
	exchangeKeys := []string{"exchange_order_id", "exchangeOrderId", "exchangeOrderID", "exch_order_id", "exchOrderId"}

	var result SahiPlaceOrderResult
	for _, obj := range parseSahiOrderMaps(body) {
		for _, key := range orderKeys {
			if result.OrderID == "" {
				result.OrderID = sahiJSONValue(obj[key])
			}
		}
		if result.OrderID == "" {
			if raw, ok := obj["order_ids"]; ok {
				var ids []json.RawMessage
				if err := json.Unmarshal(raw, &ids); err == nil && len(ids) > 0 {
					result.OrderID = sahiJSONValue(ids[0])
				}
			}
		}
		for _, key := range exchangeKeys {
			if result.ExchangeOrderID == "" {
				result.ExchangeOrderID = sahiJSONValue(obj[key])
			}
		}
	}
	return result
}

type sahiOrderbookRow struct {
	OrderID         string          `json:"order_id"`
	OmsOrderID      string          `json:"oms_order_id"`
	ExchangeOrderID json.RawMessage `json:"exchange_order_id"`
}

func (r sahiOrderbookRow) matches(orderID string) bool {
	if orderID == "" {
		return false
	}
	return r.OrderID == orderID || r.OmsOrderID == orderID
}

func (r sahiOrderbookRow) exchangeID() string {
	return sahiJSONValue(r.ExchangeOrderID)
}

type sahiOrderbookResponse struct {
	Status string             `json:"status"`
	Orders []sahiOrderbookRow `json:"orders"`
}

func parseSahiOrderbookRows(body []byte) ([]sahiOrderbookRow, error) {
	var book sahiOrderbookResponse
	if err := json.Unmarshal(body, &book); err == nil && len(book.Orders) > 0 {
		return book.Orders, nil
	}

	var single sahiOrderbookRow
	if err := json.Unmarshal(body, &single); err == nil && single.OrderID != "" {
		return []sahiOrderbookRow{single}, nil
	}

	parsed := parseSahiOrderResponse(body)
	if parsed.OrderID != "" {
		row := sahiOrderbookRow{OrderID: parsed.OrderID}
		if parsed.ExchangeOrderID != "" {
			if n, err := strconv.ParseUint(parsed.ExchangeOrderID, 10, 64); err == nil {
				row.ExchangeOrderID, _ = json.Marshal(n)
			} else {
				row.ExchangeOrderID, _ = json.Marshal(parsed.ExchangeOrderID)
			}
		}
		return []sahiOrderbookRow{row}, nil
	}

	return nil, fmt.Errorf("sahi: unable to parse order response")
}

func findSahiOrderInBook(orders []sahiOrderbookRow, orderID string) (sahiOrderbookRow, bool) {
	for _, o := range orders {
		if o.matches(orderID) {
			return o, true
		}
	}
	return sahiOrderbookRow{}, false
}

func getSahiOrderBook(token, appInstallID string) ([]sahiOrderbookRow, error) {
	req, err := http.NewRequest("GET", sahiBaseURL+"/orderbook", nil)
	if err != nil {
		return nil, err
	}
	setSahiHeaders(req, token, appInstallID)

	resp, err := sahiHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	return parseSahiOrderbookRows(body)
}

func getSahiOrderByID(token, appInstallID, orderID string) (sahiOrderbookRow, error) {
	req, err := http.NewRequest("GET", sahiBaseURL+"/orders/"+orderID, nil)
	if err != nil {
		return sahiOrderbookRow{}, err
	}
	setSahiHeaders(req, token, appInstallID)

	resp, err := sahiHTTPClient().Do(req)
	if err != nil {
		return sahiOrderbookRow{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return sahiOrderbookRow{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return sahiOrderbookRow{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	orders, err := parseSahiOrderbookRows(body)
	if err != nil || len(orders) == 0 {
		return sahiOrderbookRow{}, fmt.Errorf("sahi: unable to parse order response")
	}
	return orders[0], nil
}

// GetSahiOrderExchangeID returns the exchange order ID for a placed Sahi order.
func GetSahiOrderExchangeID(token, appInstallID, orderID string) (exchangeOrderID string, err error) {
	if token == "" || orderID == "" {
		return "", fmt.Errorf("sahi: token and orderID required")
	}

	orders, err := getSahiOrderBook(token, appInstallID)
	if err == nil {
		if row, ok := findSahiOrderInBook(orders, orderID); ok {
			if ex := row.exchangeID(); ex != "" {
				return ex, nil
			}
		}
	}

	row, err := getSahiOrderByID(token, appInstallID, orderID)
	if err != nil {
		return "", err
	}
	return row.exchangeID(), nil
}
