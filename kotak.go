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
	kotakLoginBaseURL = "https://mis.kotaksecurities.com"
	kotakNeoFinKey    = "neotradeapi"
	kotakOrderSource  = "NEOTRADEAPI"
)

// KotakSession holds trade session details returned after MPIN validation.
type KotakSession struct {
	Date       string `json:"date"`
	UCC        string `json:"ucc"`
	TradeToken string `json:"tradeToken"`
	TradeSid   string `json:"tradeSid"`
	BaseURL    string `json:"baseUrl"`
	ServerID   string `json:"serverId"`
}

// KotakOrderParams holds parameters for placing an order via Kotak Neo API.
type KotakOrderParams struct {
	ExchangeSegment string
	Product         string
	OrderType       string
	TransactionType string
	TradingSymbol   string
	Validity        string
	Quantity        int
	Price           string
	DisclosedQty    string
}

type kotakLoginData struct {
	Token      string `json:"token"`
	SID        string `json:"sid"`
	HsServerID string `json:"hsServerId"`
	BaseURL    string `json:"baseUrl"`
	Status     string `json:"status"`
}

type kotakAPIResponse struct {
	Data  kotakLoginData `json:"data"`
	Stat  string         `json:"stat"`
	Emsg  string         `json:"emsg"`
	StCode int           `json:"stCode"`
	NOrdNo string        `json:"nOrdNo"`
}

type kotakOrderBookEntry struct {
	NOrdNo    string `json:"nOrdNo"`
	ExOrdID   string `json:"exOrdId"`
	ExchOrdID string `json:"exchOrdId"`
	OrdSt     string `json:"ordSt"`
}

const kotakSessionFilePrefix = "kotak_"

func kotakSessionFileName(ucc string) string {
	return kotakSessionFilePrefix + ucc + ".json"
}

func kotakURL(base, path string) string {
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
}

// GetKotakSessionForToday reads a saved Kotak session if it is still valid for today.
func GetKotakSessionForToday(ucc string) (KotakSession, bool) {
	if ucc == "" {
		return KotakSession{}, false
	}
	data, err := os.ReadFile(kotakSessionFileName(ucc))
	if err != nil {
		return KotakSession{}, false
	}
	var session KotakSession
	if err := json.Unmarshal(data, &session); err != nil {
		return KotakSession{}, false
	}
	today := time.Now().Format("2006-01-02")
	if session.Date != today || session.TradeToken == "" || session.TradeSid == "" || session.BaseURL == "" {
		return KotakSession{}, false
	}
	return session, true
}

// SaveKotakSession writes the Kotak trade session to disk.
func SaveKotakSession(session KotakSession) error {
	if session.UCC == "" || session.TradeToken == "" || session.TradeSid == "" || session.BaseURL == "" {
		return fmt.Errorf("kotak: incomplete session")
	}
	session.Date = time.Now().Format("2006-01-02")
	data, err := json.MarshalIndent(session, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(kotakSessionFileName(session.UCC), data, 0600)
}

// KotakAutoLogin performs TOTP login and MPIN validation to obtain a trade session.
func KotakAutoLogin(accessToken, mobileNumber, ucc, mpin, totpSecret string) (KotakSession, error) {
	if accessToken == "" || mobileNumber == "" || ucc == "" || mpin == "" || totpSecret == "" {
		return KotakSession{}, fmt.Errorf("kotak: accessToken, mobileNumber, ucc, mpin and totpSecret required")
	}
	mobileNumber = normalizeKotakMobileNumber(mobileNumber)

	otp, err := totp.GenerateCode(totpSecret, time.Now())
	if err != nil {
		return KotakSession{}, fmt.Errorf("kotak: generate TOTP: %w", err)
	}

	viewToken, viewSid, err := kotakTOTPLogin(accessToken, mobileNumber, ucc, otp)
	if err != nil {
		return KotakSession{}, err
	}

	tradeToken, tradeSid, baseURL, serverID, err := kotakTOTPValidate(accessToken, viewSid, viewToken, mpin)
	if err != nil {
		return KotakSession{}, err
	}

	session := KotakSession{
		UCC:        ucc,
		TradeToken: tradeToken,
		TradeSid:   tradeSid,
		BaseURL:    baseURL,
		ServerID:   serverID,
	}
	if err := SaveKotakSession(session); err != nil {
		return session, fmt.Errorf("kotak: save session: %w", err)
	}
	return session, nil
}

func normalizeKotakMobileNumber(mobile string) string {
	mobile = strings.TrimSpace(mobile)
	mobile = strings.ReplaceAll(mobile, " ", "")
	mobile = strings.ReplaceAll(mobile, "-", "")
	if mobile == "" {
		return mobile
	}
	if strings.HasPrefix(mobile, "+") {
		return mobile
	}
	if strings.HasPrefix(mobile, "91") && len(mobile) == 12 {
		return "+" + mobile
	}
	if len(mobile) == 10 {
		return "+91" + mobile
	}
	return "+" + strings.TrimPrefix(mobile, "0")
}

func kotakTOTPLogin(accessToken, mobileNumber, ucc, otp string) (viewToken, viewSid string, err error) {
	body, err := json.Marshal(map[string]string{
		"mobileNumber": mobileNumber,
		"ucc":          ucc,
		"totp":         otp,
	})
	if err != nil {
		return "", "", fmt.Errorf("kotak: marshal login request: %w", err)
	}

	req, err := http.NewRequest("POST", kotakURL(kotakLoginBaseURL, "login/1.0/tradeApiLogin"), bytes.NewReader(body))
	if err != nil {
		return "", "", fmt.Errorf("kotak: create login request: %w", err)
	}
	req.Header.Set("Authorization", accessToken)
	req.Header.Set("neo-fin-key", kotakNeoFinKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	respBody, statusCode, err := kotakDoRequest(req)
	if err != nil {
		return "", "", err
	}
	if statusCode < 200 || statusCode >= 300 {
		return "", "", fmt.Errorf("kotak: login failed (HTTP %d): %s", statusCode, string(respBody))
	}

	var resp kotakAPIResponse
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return "", "", fmt.Errorf("kotak: parse login response: %w (body: %s)", err, string(respBody))
	}
	if resp.Data.Token == "" || resp.Data.SID == "" {
		return "", "", fmt.Errorf("kotak: login missing token/sid: %s", string(respBody))
	}
	return resp.Data.Token, resp.Data.SID, nil
}

func kotakTOTPValidate(accessToken, viewSid, viewToken, mpin string) (tradeToken, tradeSid, baseURL, serverID string, err error) {
	body, err := json.Marshal(map[string]string{"mpin": mpin})
	if err != nil {
		return "", "", "", "", fmt.Errorf("kotak: marshal validate request: %w", err)
	}

	req, err := http.NewRequest("POST", kotakURL(kotakLoginBaseURL, "login/1.0/tradeApiValidate"), bytes.NewReader(body))
	if err != nil {
		return "", "", "", "", fmt.Errorf("kotak: create validate request: %w", err)
	}
	req.Header.Set("Authorization", accessToken)
	req.Header.Set("sid", viewSid)
	req.Header.Set("Auth", viewToken)
	req.Header.Set("neo-fin-key", kotakNeoFinKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	respBody, statusCode, err := kotakDoRequest(req)
	if err != nil {
		return "", "", "", "", err
	}
	if statusCode < 200 || statusCode >= 300 {
		return "", "", "", "", fmt.Errorf("kotak: validate failed (HTTP %d): %s", statusCode, string(respBody))
	}

	var resp kotakAPIResponse
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return "", "", "", "", fmt.Errorf("kotak: parse validate response: %w (body: %s)", err, string(respBody))
	}
	if resp.Data.Token == "" || resp.Data.SID == "" || resp.Data.BaseURL == "" {
		return "", "", "", "", fmt.Errorf("kotak: validate missing session fields: %s", string(respBody))
	}
	return resp.Data.Token, resp.Data.SID, resp.Data.BaseURL, resp.Data.HsServerID, nil
}

func kotakDoRequest(req *http.Request) ([]byte, int, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("kotak: request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("kotak: read response: %w", err)
	}
	return body, resp.StatusCode, nil
}

// PlaceKotakOrder places an order via Kotak Neo quick order API.
func PlaceKotakOrder(session KotakSession, p KotakOrderParams) (orderID string, err error) {
	if session.TradeToken == "" || session.TradeSid == "" || session.BaseURL == "" {
		return "", fmt.Errorf("kotak: trade session required")
	}
	if p.TradingSymbol == "" || p.ExchangeSegment == "" {
		return "", fmt.Errorf("kotak: tradingSymbol and exchangeSegment required")
	}

	price := p.Price
	if price == "" {
		price = "0"
	}
	disclosedQty := p.DisclosedQty
	if disclosedQty == "" {
		disclosedQty = "0"
	}

	jData, err := json.Marshal(map[string]string{
		"am":  "NO",
		"dq":  disclosedQty,
		"es":  p.ExchangeSegment,
		"mp":  "0",
		"pc":  p.Product,
		"pf":  "N",
		"pr":  price,
		"pt":  p.OrderType,
		"qt":  strconv.Itoa(p.Quantity),
		"rt":  p.Validity,
		"tp":  "0",
		"ts":  p.TradingSymbol,
		"tt":  p.TransactionType,
		"os":  kotakOrderSource,
	})
	if err != nil {
		return "", fmt.Errorf("kotak: marshal order request: %w", err)
	}

	form := url.Values{}
	form.Set("jData", string(jData))

	orderURL := kotakURL(session.BaseURL, "quick/order/rule/ms/place")
	if session.ServerID != "" {
		orderURL += "?sId=" + url.QueryEscape(session.ServerID)
	}

	req, err := http.NewRequest("POST", orderURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("kotak: create order request: %w", err)
	}
	req.Header.Set("Sid", session.TradeSid)
	req.Header.Set("Auth", session.TradeToken)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	respBody, statusCode, err := kotakDoRequest(req)
	if err != nil {
		return "", err
	}

	var result kotakAPIResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", fmt.Errorf("kotak: parse order response: %w (body: %s)", err, string(respBody))
	}
	if result.Stat != "" && !strings.EqualFold(result.Stat, "Ok") {
		msg := result.Emsg
		if msg == "" {
			msg = string(respBody)
		}
		return "", fmt.Errorf("kotak: order failed: %s", msg)
	}
	if result.NOrdNo == "" || statusCode < 200 || statusCode >= 300 {
		msg := result.Emsg
		if msg == "" {
			msg = string(respBody)
		}
		return "", fmt.Errorf("kotak: order failed (HTTP %d): %s", statusCode, msg)
	}
	return result.NOrdNo, nil
}

func kotakExchangeIDFromEntry(entry kotakOrderBookEntry) string {
	for _, id := range []string{entry.ExOrdID, entry.ExchOrdID} {
		if isValidExchangeOrderID(id) {
			return id
		}
	}
	return ""
}

func kotakTradeRequest(session KotakSession, method, path string, formBody string) ([]byte, int, error) {
	reqURL := kotakURL(session.BaseURL, path)
	if session.ServerID != "" {
		sep := "?"
		if strings.Contains(reqURL, "?") {
			sep = "&"
		}
		reqURL += sep + "sId=" + url.QueryEscape(session.ServerID)
	}

	var bodyReader io.Reader
	if formBody != "" {
		bodyReader = strings.NewReader(formBody)
	}
	req, err := http.NewRequest(method, reqURL, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Sid", session.TradeSid)
	req.Header.Set("Auth", session.TradeToken)
	req.Header.Set("Accept", "application/json")
	if formBody != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	return kotakDoRequest(req)
}

func getKotakOrderHistoryExchangeID(session KotakSession, orderID string) (string, error) {
	jData, err := json.Marshal(map[string]string{"nOrdNo": orderID})
	if err != nil {
		return "", err
	}
	form := url.Values{}
	form.Set("jData", string(jData))

	respBody, statusCode, err := kotakTradeRequest(session, "POST", "quick/order/history", form.Encode())
	if err != nil {
		return "", err
	}
	if statusCode < 200 || statusCode >= 300 {
		return "", fmt.Errorf("order history failed (HTTP %d): %s", statusCode, string(respBody))
	}

	// History response is nested: {"data": {"stat":"Ok","data":[...]}} or {"stat":"Ok","data":[...]}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(respBody, &top); err != nil {
		return "", fmt.Errorf("parse order history: %w", err)
	}

	for _, key := range []string{"data"} {
		raw, ok := top[key]
		if !ok {
			continue
		}
		if id := kotakExtractExchangeIDFromHistory(raw); id != "" {
			return id, nil
		}
	}
	if id := kotakExtractExchangeIDFromHistory(respBody); id != "" {
		return id, nil
	}
	return "", nil
}

func kotakExtractExchangeIDFromHistory(raw json.RawMessage) string {
	var entries []kotakOrderBookEntry
	if err := json.Unmarshal(raw, &entries); err == nil {
		for _, entry := range entries {
			if id := kotakExchangeIDFromEntry(entry); id != "" {
				return id
			}
		}
	}

	var wrapped struct {
		Data []kotakOrderBookEntry `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil {
		for _, entry := range wrapped.Data {
			if id := kotakExchangeIDFromEntry(entry); id != "" {
				return id
			}
		}
	}

	var single kotakOrderBookEntry
	if err := json.Unmarshal(raw, &single); err == nil {
		return kotakExchangeIDFromEntry(single)
	}
	return ""
}

func getKotakOrderBookExchangeID(session KotakSession, orderID string) (string, error) {
	respBody, statusCode, err := kotakTradeRequest(session, "GET", "quick/user/orders", "")
	if err != nil {
		return "", err
	}
	if statusCode < 200 || statusCode >= 300 {
		return "", fmt.Errorf("order book failed (HTTP %d): %s", statusCode, string(respBody))
	}

	var resp struct {
		Data []kotakOrderBookEntry `json:"data"`
	}
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return "", fmt.Errorf("parse order book: %w (body: %s)", err, string(respBody))
	}
	for _, entry := range resp.Data {
		if entry.NOrdNo == orderID {
			if id := kotakExchangeIDFromEntry(entry); id != "" {
				return id, nil
			}
		}
	}
	return "", nil
}

func getKotakTradeReportExchangeID(session KotakSession, orderID string) (string, error) {
	respBody, statusCode, err := kotakTradeRequest(session, "GET", "quick/user/trades", "")
	if err != nil {
		return "", err
	}
	if statusCode < 200 || statusCode >= 300 {
		return "", fmt.Errorf("trade report failed (HTTP %d): %s", statusCode, string(respBody))
	}

	var resp struct {
		Data []kotakOrderBookEntry `json:"data"`
	}
	if err := json.Unmarshal(respBody, &resp); err != nil {
		var single struct {
			Data kotakOrderBookEntry `json:"data"`
		}
		if err2 := json.Unmarshal(respBody, &single); err2 != nil {
			return "", fmt.Errorf("parse trade report: %w", err)
		}
		if single.Data.NOrdNo == orderID {
			return kotakExchangeIDFromEntry(single.Data), nil
		}
		return "", nil
	}
	for _, entry := range resp.Data {
		if entry.NOrdNo == orderID {
			if id := kotakExchangeIDFromEntry(entry); id != "" {
				return id, nil
			}
		}
	}
	return "", nil
}

// GetKotakOrderExchangeID fetches the exchange order ID using history, order book, then trades.
func GetKotakOrderExchangeID(session KotakSession, orderID string) (exchangeOrderID string, err error) {
	if session.TradeToken == "" || session.TradeSid == "" || session.BaseURL == "" || orderID == "" {
		return "", fmt.Errorf("kotak: session and orderID required")
	}

	tryFns := []func(KotakSession, string) (string, error){
		getKotakOrderHistoryExchangeID,
		getKotakOrderBookExchangeID,
		getKotakTradeReportExchangeID,
	}
	for _, fn := range tryFns {
		id, err := fn(session, orderID)
		if err != nil {
			return "", err
		}
		if id != "" {
			return id, nil
		}
	}
	return "", nil
}

func toKotakExchangeSegment(exchange string) string {
	switch strings.ToUpper(strings.TrimSpace(exchange)) {
	case "NSE":
		return "nse_cm"
	case "BSE":
		return "bse_cm"
	case "NFO":
		return "nse_fo"
	case "BFO":
		return "bse_fo"
	default:
		return "nse_cm"
	}
}

func toKotakOrderType(orderType string) string {
	switch strings.ToUpper(strings.TrimSpace(orderType)) {
	case "MARKET", "MKT":
		return "MKT"
	case "SL":
		return "SL"
	case "SL-M", "SLM":
		return "SL-M"
	default:
		return "L"
	}
}

func toKotakTransactionType(transactionType string) string {
	switch strings.ToUpper(strings.TrimSpace(transactionType)) {
	case "SELL", "S":
		return "S"
	default:
		return "B"
	}
}

func toKotakTradingSymbol(symbol string) string {
	symbol = strings.TrimSpace(symbol)
	if symbol == "" {
		return symbol
	}
	if strings.Contains(symbol, "-") {
		return symbol
	}
	return symbol + "-EQ"
}
