package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Abhi13027/go-arrow/arrow"
	"github.com/joho/godotenv"
	"github.com/rs/zerolog"
)

func main() {
	zerolog.SetGlobalLevel(zerolog.Disabled)
	godotenv.Load()

	zerodhaUserID := os.Getenv("ZERODHA_USERID")
	zerodhaPassword := os.Getenv("ZERODHA_PASSWORD")
	zerodhaApiKey := os.Getenv("ZERODHA_API_KEY")
	zerodhaApiSecret := os.Getenv("ZERODHA_API_SECRET")
	zerodhaTotpSecret := os.Getenv("ZERODHA_TOTP_SECRET")

	totpOffsetSec := 0
	if s := os.Getenv("ZERODHA_TOTP_OFFSET_SEC"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			totpOffsetSec = n
		}
	}

	var accessToken, zerodhaApiKeyUsed string
	if token, apiKey, ok := GetTokenForToday(zerodhaUserID); ok {
		fmt.Println("Using existing Zerodha token for today.")
		accessToken, zerodhaApiKeyUsed = token, apiKey
	} else {
		status, tok, userName := ZerodhaAutoLogin(zerodhaUserID, zerodhaPassword, zerodhaApiKey, zerodhaApiSecret, zerodhaTotpSecret, totpOffsetSec)
		if status != SUCCESS {
			fmt.Println("Zerodha login failed.")
			os.Exit(1)
		}
		accessToken, zerodhaApiKeyUsed = tok, zerodhaApiKey
		fmt.Println("Zerodha login successful. User:", userName)
	}

	arrowUserID := os.Getenv("ARROW_USERID")
	arrowPassword := os.Getenv("ARROW_PASSWORD")
	arrowTotpKey := os.Getenv("ARROW_TOTP_SECRET")
	arrowAppID := os.Getenv("ARROW_APP_ID")
	arrowAppSecret := os.Getenv("ARROW_APP_SECRET")

	arrowClient := arrow.NewClient(arrowAppID, arrowAppSecret)
	ConfigureArrowClient(arrowClient)
	if token, ok := GetArrowTokenFromFile(arrowUserID); ok {
		arrowClient.SetToken(token)
		fmt.Println("Using existing Arrow token for today.")
	} else if err := ArrowAutoLogin(arrowClient, arrowUserID, arrowPassword, arrowTotpKey); err != nil {
		fmt.Println("Arrow login failed:", err)
		os.Exit(1)
	} else {
		fmt.Println("Arrow login successful.")
		if err := SaveArrowTokenToFile(arrowUserID, arrowClient.GetToken()); err != nil {
			fmt.Println("Arrow token save warning:", err)
		}
	}
	WarmupArrowConnection(arrowClient)

	dhanClientId := os.Getenv("DHAN_CLIENT_ID")
	dhanPin := os.Getenv("DHAN_PIN")
	dhanTotpSecret := os.Getenv("DHAN_TOTP_SECRET")
	dhanSecurityId := getEnv("DHAN_SECURITY_ID", "14366")
	if dhanClientId == "" || dhanPin == "" || dhanTotpSecret == "" {
		fmt.Println("Dhan credentials missing: set DHAN_CLIENT_ID, DHAN_PIN and DHAN_TOTP_SECRET in .env")
		os.Exit(1)
	}
	var dhanToken string
	if token, ok := GetDhanTokenFromFile(dhanClientId); ok {
		fmt.Println("Using existing Dhan token from file.")
		dhanToken = token
	} else if token := os.Getenv("DHAN_TOKEN"); token != "" {
		fmt.Println("Using Dhan token from env.")
		dhanToken = token
	} else {
		token, expiry, err := GenerateDhanToken(dhanClientId, dhanPin, dhanTotpSecret)
		if err != nil {
			fmt.Println("Dhan token generation failed:", err)
			os.Exit(1)
		}
		dhanToken = token
		if err := SaveDhanTokenToFile(dhanClientId, token, expiry); err != nil {
			fmt.Println("Dhan token save warning:", err)
		} else {
			fmt.Println("Dhan login successful (token saved to dhan_" + dhanClientId + ".json).")
		}
	}

	kotakAccessToken := os.Getenv("KOTAK_ACCESS_TOKEN")
	kotakMobileNumber := os.Getenv("KOTAK_MOBILE_NUMBER")
	kotakUCC := os.Getenv("KOTAK_UCC")
	kotakMPIN := os.Getenv("KOTAK_MPIN")
	kotakTotpSecret := os.Getenv("KOTAK_TOTP_SECRET")
	if kotakAccessToken == "" || kotakMobileNumber == "" || kotakUCC == "" || kotakMPIN == "" || kotakTotpSecret == "" {
		fmt.Println("Kotak credentials missing: set KOTAK_ACCESS_TOKEN, KOTAK_MOBILE_NUMBER, KOTAK_UCC, KOTAK_MPIN and KOTAK_TOTP_SECRET in .env")
		os.Exit(1)
	}
	var kotakSession KotakSession
	if session, ok := GetKotakSessionForToday(kotakUCC); ok {
		fmt.Println("Using existing Kotak session for today.")
		kotakSession = session
	} else {
		session, err := KotakAutoLogin(kotakAccessToken, kotakMobileNumber, kotakUCC, kotakMPIN, kotakTotpSecret)
		if err != nil {
			fmt.Println("Kotak login failed:", err)
			os.Exit(1)
		}
		kotakSession = session
		fmt.Println("Kotak login successful (session saved to kotak_" + kotakUCC + ".json).")
	}

	// Order params (same order on all brokers for fair comparison). Override via env.
	symbol := getEnv("ORDER_SYMBOL", "IDEA")
	exchange := getEnv("ORDER_EXCHANGE", "NSE")
	transactionType := getEnv("ORDER_TRANSACTION_TYPE", "BUY")
	orderTypeZerodha := getEnv("ORDER_ORDER_TYPE", "LIMIT") // Zerodha: "MARKET", "LIMIT", "SL", "SL-M"
	price := getEnv("ORDER_PRICE", "13.00")                 // Limit price in Rs (e.g. 10)
	product := getEnv("ORDER_PRODUCT", "MIS")
	validity := getEnv("ORDER_VALIDITY", "DAY")
	qtyStr := getEnv("ORDER_QUANTITY", "1")
	qty, _ := strconv.Atoi(qtyStr)
	if qty <= 0 {
		qty = 1
	}

	// Zerodha Kite: tradingsymbol, exchange, transaction_type, order_type, quantity, product, validity, price
	zerodhaParams := ZerodhaOrderParams{
		Tradingsymbol:   symbol,
		Exchange:        exchange,
		TransactionType: transactionType,
		OrderType:       orderTypeZerodha,
		Quantity:        qty,
		Product:         product,
		Validity:        validity,
		Price:           price,
	}

	// Arrow: Product I=MIS, C=CNC, M=NRML; TransactionType B=BUY, S=SELL; Symbol with -EQ suffix (e.g. IDEA -> IDEA-EQ)
	arrowProduct := toArrowProduct(product)
	arrowTransactionType := toArrowTransactionType(transactionType)
	arrowSymbol := toArrowSymbol(symbol)

	arrowOrderType := "LMT" // Arrow uses "LMT" for limit, "MKT" for market
	if orderTypeZerodha == "MARKET" {
		arrowOrderType = "MKT"
	}

	arrowOrder := arrow.OrderRequest{
		Symbol:          arrowSymbol,
		Exchange:        exchange,
		DisclosedQty:    "0",
		TransactionType: arrowTransactionType,
		OrderType:       arrowOrderType,
		Quantity:        strconv.Itoa(qty),
		Product:         arrowProduct,
		Validity:        validity,
		Price:           price,
	}

	dhanOrderParams := DhanOrderParams{
		DhanClientId:      dhanClientId,
		SecurityId:        dhanSecurityId,
		TransactionType:   transactionType,
		ExchangeSegment:   "NSE_EQ",
		ProductType:       "INTRADAY",
		OrderType:         orderTypeZerodha,
		Validity:          validity,
		Quantity:          qty,
		Price:             price,
		DisclosedQuantity: "0",
	}

	if orderTypeZerodha == "MARKET" {
		dhanOrderParams.Price = ""
	}

	kotakTradingSymbol := getEnv("KOTAK_TRADING_SYMBOL", toKotakTradingSymbol(symbol))
	kotakOrderParams := KotakOrderParams{
		ExchangeSegment: toKotakExchangeSegment(exchange),
		Product:         product,
		OrderType:       toKotakOrderType(orderTypeZerodha),
		TransactionType: toKotakTransactionType(transactionType),
		TradingSymbol:   kotakTradingSymbol,
		Validity:        validity,
		Quantity:        qty,
		Price:           price,
		DisclosedQty:    "0",
	}
	if orderTypeZerodha == "MARKET" {
		kotakOrderParams.Price = "0"
	}

	arrowOrderPayload, err := json.Marshal(arrowOrder)
	if err != nil {
		fmt.Println("Arrow order marshal failed:", err)
		os.Exit(1)
	}

	// Place order on all brokers concurrently and measure time
	var (
		zerodhaOrderID string
		zerodhaErr     error
		zerodhaElapsed time.Duration
		arrowOrderNo   string
		arrowErr       error
		arrowElapsed   time.Duration
		dhanOrderID    string
		dhanErr        error
		dhanElapsed    time.Duration
		kotakOrderID   string
		kotakErr       error
		kotakElapsed   time.Duration
		wg             sync.WaitGroup
	)

	wg.Add(4)

	go func() {
		defer wg.Done()
		start := time.Now()
		zerodhaOrderID, zerodhaErr = PlaceZerodhaOrder(zerodhaApiKeyUsed, accessToken, zerodhaParams)
		if zerodhaErr != nil {
			time.Sleep(time.Second)
			zerodhaOrderID, zerodhaErr = PlaceZerodhaOrder(zerodhaApiKeyUsed, accessToken, zerodhaParams)
		}
		zerodhaElapsed = time.Since(start)
	}()

	go func() {
		defer wg.Done()
		start := time.Now()
		resp, err := PlaceArrowOrderPayload(arrowClient, "/regular", arrowOrderPayload)
		arrowElapsed = time.Since(start)
		if err != nil {
			arrowErr = err
			return
		}
		arrowOrderNo = resp
	}()

	go func() {
		defer wg.Done()
		start := time.Now()
		dhanOrderID, dhanErr = PlaceDhanOrder(dhanToken, dhanOrderParams)
		if dhanErr != nil && isDhanInvalidToken(dhanErr) {
			if newToken, err := RefreshDhanToken(dhanClientId, dhanPin, dhanTotpSecret); err == nil {
				dhanToken = newToken
				fmt.Println("Dhan token refreshed, retrying order.")
				dhanOrderID, dhanErr = PlaceDhanOrder(dhanToken, dhanOrderParams)
			}
		}
		dhanElapsed = time.Since(start)
	}()

	go func() {
		defer wg.Done()
		start := time.Now()
		kotakOrderID, kotakErr = PlaceKotakOrder(kotakSession, kotakOrderParams)
		kotakElapsed = time.Since(start)
	}()

	wg.Wait()

	fmt.Println("----------------------------------------")
	fmt.Println("Zerodha:", zerodhaElapsed)
	if zerodhaErr != nil {
		fmt.Println("  Error:", zerodhaErr)
	} else {
		fmt.Println("  Order ID:", zerodhaOrderID)
	}
	fmt.Println("Arrow:", arrowElapsed)
	if arrowErr != nil {
		fmt.Println("  Error:", arrowErr)
	} else {
		fmt.Println("  Order No:", arrowOrderNo)
	}
	fmt.Println("Dhan:", dhanElapsed)
	if dhanErr != nil {
		fmt.Println("  Error:", dhanErr)
	} else {
		fmt.Println("  Order ID:", dhanOrderID)
	}
	fmt.Println("Kotak:", kotakElapsed)
	if kotakErr != nil {
		fmt.Println("  Error:", kotakErr)
	} else {
		fmt.Println("  Order ID:", kotakOrderID)
	}
	fmt.Println("----------------------------------------")
	// Rank by response time (1=fastest, 2=2nd, ...)
	type brokerTime struct {
		name string
		d    time.Duration
	}
	byTime := []brokerTime{
		{"Zerodha", zerodhaElapsed},
		{"Arrow", arrowElapsed},
		{"Dhan", dhanElapsed},
		{"Kotak", kotakElapsed},
	}
	sort.Slice(byTime, func(i, j int) bool { return byTime[i].d < byTime[j].d })
	fmt.Println("Verdict (by response time):")
	for i, b := range byTime {
		label := fmt.Sprintf("%d.", i+1)
		switch i {
		case 0:
			fmt.Println(" ", label, "Fastest:", b.name)
		case 1:
			fmt.Println(" ", label, "2nd fastest:", b.name)
		case 2:
			fmt.Println(" ", label, "3rd fastest:", b.name)
		default:
			fmt.Printf("  %s %dth fastest: %s\n", label, i+1, b.name)
		}
	}

	// Fetch and print exchange order IDs for all brokers
	fmt.Println("----------------------------------------")
	fmt.Println("Exchange Order IDs:")
	var zerodhaExOrderID, arrowExOrderID, dhanExOrderID string
	if zerodhaErr == nil && zerodhaOrderID != "" {
		for attempt := 0; attempt < 5; attempt++ {
			if attempt > 0 {
				time.Sleep(time.Second)
			}
			var err error
			zerodhaExOrderID, err = GetZerodhaOrderExchangeID(zerodhaApiKeyUsed, accessToken, zerodhaOrderID)
			if err != nil {
				fmt.Println("  Zerodha exchange order ID:", "(fetch failed:", err, ")")
				break
			}
			if zerodhaExOrderID != "" {
				fmt.Println("  Zerodha exchange order ID:", zerodhaExOrderID)
				break
			}
		}
		if zerodhaExOrderID == "" {
			fmt.Println("  Zerodha exchange order ID:", "(pending at exchange)")
		}
	}
	if arrowErr == nil && arrowOrderNo != "" {
		var err error
		arrowExOrderID, err = GetArrowOrderExchangeID(arrowClient, arrowOrderNo)
		if err != nil {
			fmt.Println("  Arrow exchange order ID:", "(fetch failed:", err, ")")
		} else if arrowExOrderID != "" {
			fmt.Println("  Arrow exchange order ID:", arrowExOrderID)
		} else {
			fmt.Println("  Arrow exchange order ID:", "(pending)")
		}
	}
	if dhanErr == nil && dhanOrderID != "" {
		for attempt := 0; attempt < 5; attempt++ {
			if attempt > 0 {
				time.Sleep(time.Second)
			}
			var err error
			dhanExOrderID, err = GetDhanOrderExchangeID(dhanToken, dhanOrderID)
			if err != nil {
				fmt.Println("  Dhan exchange order ID:", "(fetch failed:", err, ")")
				break
			}
			if dhanExOrderID != "" && isValidExchangeOrderID(dhanExOrderID) {
				fmt.Println("  Dhan exchange order ID:", dhanExOrderID)
				break
			}
		}
		if dhanExOrderID == "" || !isValidExchangeOrderID(dhanExOrderID) {
			fmt.Println("  Dhan exchange order ID:", "(pending)")
			dhanExOrderID = "" // exclude from verdict comparison
		}
	}
	var kotakExOrderID string
	if kotakErr == nil && kotakOrderID != "" {
		for attempt := 0; attempt < 10; attempt++ {
			if attempt > 0 {
				time.Sleep(500 * time.Millisecond)
			}
			var err error
			kotakExOrderID, err = GetKotakOrderExchangeID(kotakSession, kotakOrderID)
			if err != nil {
				fmt.Println("  Kotak exchange order ID:", "(fetch failed:", err, ")")
				break
			}
			if kotakExOrderID != "" && isValidExchangeOrderID(kotakExOrderID) {
				fmt.Println("  Kotak exchange order ID:", kotakExOrderID)
				break
			}
		}
		if kotakExOrderID == "" || !isValidExchangeOrderID(kotakExOrderID) {
			fmt.Println("  Kotak exchange order ID:", "(pending)")
			kotakExOrderID = ""
		}
	}
	type brokerExID struct {
		name string
		id   int64
	}
	var ids []brokerExID
	for _, b := range []struct {
		name string
		s    string
	}{
		{"Zerodha", zerodhaExOrderID},
		{"Arrow", arrowExOrderID},
		{"Dhan", dhanExOrderID},
		{"Kotak", kotakExOrderID},
	} {
		if b.s == "" || !isValidExchangeOrderID(b.s) {
			continue
		}
		n, err := strconv.ParseInt(b.s, 10, 64)
		if err != nil || n == 0 {
			continue
		}
		ids = append(ids, brokerExID{b.name, n})
	}
	if len(ids) >= 2 {
		sort.Slice(ids, func(i, j int) bool { return ids[i].id < ids[j].id })
		fmt.Println("  ---")
		fmt.Println("  Verdict (by exchange order ID — lowest = first at exchange):")
		for i, x := range ids {
			rank := i + 1
			var label string
			switch rank {
			case 1:
				label = "Fastest"
			case 2:
				label = "2nd fastest"
			case 3:
				label = "3rd fastest"
			case 4:
				label = "4th fastest"
			default:
				label = fmt.Sprintf("%dth fastest", rank)
			}
			fmt.Printf("  %d. %s: %s (exchange order ID: %d)\n", rank, label, x.name, x.id)
		}
		for i := 0; i < len(ids); i++ {
			for j := i + 1; j < len(ids); j++ {
				diff := ids[i].id - ids[j].id
				if diff < 0 {
					diff = -diff
				}
				fmt.Printf("  Difference |%s - %s|: %d\n", ids[i].name, ids[j].name, diff)
			}
		}
	}
	fmt.Println("----------------------------------------")

	if err := SaveArrowTokenToFile(arrowUserID, arrowClient.GetToken()); err != nil {
		fmt.Println("Arrow token save warning:", err)
	}
}

func getEnv(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

func isValidExchangeOrderID(id string) bool {
	switch strings.TrimSpace(strings.ToUpper(id)) {
	case "", "0", "NA", "--", "N/A":
		return false
	default:
		return true
	}
}

// toArrowSymbol converts symbol to Arrow format with -EQ suffix for equity (e.g. IDEA -> IDEA-EQ).
func toArrowSymbol(symbol string) string {
	symbol = strings.TrimSpace(symbol)
	if symbol == "" {
		return symbol
	}
	if strings.Contains(symbol, "-") {
		return symbol // already has segment suffix (e.g. IDEA-EQ, RELIANCE-BE)
	}
	return symbol + "-EQ"
}

// toArrowProduct converts Zerodha/Kite product to Arrow's single-letter: MIS->I, CNC->C, NRML->M.
func toArrowProduct(product string) string {
	switch strings.ToUpper(product) {
	case "MIS":
		return "I"
	case "CNC":
		return "C"
	case "NRML":
		return "M"
	default:
		return "I" // default to MIS
	}
}

// toArrowTransactionType converts BUY->B, SELL->S for Arrow API.
func toArrowTransactionType(transactionType string) string {
	switch strings.ToUpper(transactionType) {
	case "BUY":
		return "B"
	case "SELL":
		return "S"
	default:
		return "B"
	}
}
