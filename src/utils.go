package main

import (
	"bufio"
	"bytes" // required for TOTP
	"database/sql"
	"encoding/base64" // required for TOTP
	"errors"
	"fmt"
	"github.com/pquerna/otp/totp" // required for TOTP
	"html/template"
	"image/png" // required for TOTP
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

func (a *App) Error(w http.ResponseWriter, r *http.Request, errs ...string) {
	msg := strings.Join(errs, "")

	a.Log.Error("request error",
		"path", r.URL.Path,
		"errors", msg,
	)

	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusInternalServerError)

	ts, ok := a.TemplateCache["error.html"]
	if !ok {
		fmt.Fprint(w, "Failed to load error.html template")
		return
	}

	data := Page{
		Err:        msg,
		IsLoggedIn: a.HasSessionToken(r),
	}

	if err := ts.Execute(w, data); err != nil {
		fmt.Fprintf(w, "Failed to render template: %s\n", err.Error())
	}
}

func (a *App) ApiError(w http.ResponseWriter, r *http.Request, errs ...string) {
	w.WriteHeader(http.StatusInternalServerError)
	msg := strings.Join(errs, "")

	a.Log.Error("request api error",
		"path", r.URL.Path,
		"errors", msg,
	)

	fmt.Fprint(w, msg)
}

func (a *App) ValidateFormFields(username, password string, validatePassword bool) (bool, error) {
	// Username:
	// - ASCII only
	// - No spaces, quotes, slashes/backslashes
	usernameRegex := regexp.MustCompile(`^[\x21\x23-\x26\x28-\x2E\x30-\x39\x3A-\x7E]+$`)
	// excludes: space (0x20), " (0x22), ' (0x27), / (0x2F), \ (0x5C)

	if !usernameRegex.MatchString(username) {
		return false, errors.New("invalid username format")
	}

	if validatePassword {
		// Password:
		// Use a memorable passphrase rather than arbitrary character rules.
		if len([]rune(password)) < 12 || len([]rune(password)) > 256 {
			return false, errors.New("invalid password format")
		}
	}

	return true, nil
}

func (a *App) Return404(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusNotFound)

	ts, ok := a.TemplateCache["404.html"]
	if !ok {
		fmt.Fprint(w, "Failed to load 404.html template")
		return
	}

	data := Page{
		IsLoggedIn: a.HasSessionToken(r),
	}

	if err := ts.Execute(w, data); err != nil {
		fmt.Fprintf(w, "Failed to render template: %s\n", err.Error())
	}
}

func (a *App) HasSessionToken(r *http.Request) bool {
	cookie, err := r.Cookie("session_token")
	if err != nil {
		return false
	}

	if cookie.Value == "" {
		return false
	}

	var ok bool
	ok, err = a.CheckReqSessionTok(r)
	if err != nil {
		fmt.Printf("Failed to check users session token: %s\n", err.Error())
		return false
	}

	if !ok {
		return false
	}

	return true
}

func (a *App) CheckReqSessionTok(r *http.Request) (bool, error) {
	cookie, err := r.Cookie("session_token")

	if err != nil {
		if errors.Is(err, http.ErrNoCookie) {
			return false, nil
		}

		return false, fmt.Errorf(
			"failed to check the session token in your HTTP request: %w",
			err,
		)
	}

	if cookie.Value == "" {
		return false, errors.New("Failed to check the session token in your HTTP request: empty cookie value")
	}

	var uid uint64
	uid, err = a.GetUIDFromToken(cookie.Value)
	if err != nil {
		return false, errors.New("Failed to get the uid from your session token: " + err.Error())
	}

	if uid == 0 { // if this ever happens, send @astr0_steve on discord a DM or Friend Request please, you can also find me on "Cubyz Discord"
		return false, errors.New("Failed to get the username from your session token: uid is 0")
	}

	var ok bool
	ok, err = a.CheckSessionToken(uid, cookie.Value)
	if err != nil {
		return false, errors.New("Failed to check if the session token in your HTTP request is valid: " + err.Error())
	}

	if ok {
		return true, nil
	}

	return false, nil
}

func (a *App) NoEmbedrender(w http.ResponseWriter, r *http.Request, status int, page string, data any) {
	ts, ok := a.TemplateCache[page]
	if !ok {
		a.Error(w, r, fmt.Sprintf("the template %s does not exist", page))
		return
	}

	w.WriteHeader(status)

	if err := ts.Execute(w, data); err != nil {
		a.Error(w, r, "template execution failed: "+err.Error())
	}
}

func (a *App) LoadBannedWords() error {
	a.BannedWords = make(map[string]struct{})

	file, err := staticFS.Open("static/banned-words.txt")
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		word := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if word == "" || strings.HasPrefix(word, "#") {
			continue
		}
		a.BannedWords[word] = struct{}{}
	}

	if err := scanner.Err(); err != nil && err != io.EOF {
		return err
	}

	return nil
}

func (a *App) ContainsBannedWord(input string) bool {
	words := strings.Fields(strings.ToLower(input))
	for _, word := range words {
		cleaned := strings.Trim(word, "!?.,;:\"'()[]{}")
		if _, ok := a.BannedWords[cleaned]; ok {
			return true
		}
	}
	return false
}

func (a *App) CheckBanned(input string) (bool, string) {
	words := strings.Fields(strings.ToLower(input))
	for _, word := range words {
		cleaned := strings.Trim(word, "!?.,;:\"'()[]{}")
		if _, ok := a.BannedWords[cleaned]; ok {
			return true, cleaned
		}
	}
	return false, ""
}

func (a *App) GenerateCSRFToken() (string, error) {
	return generateToken(32)
}

func (a *App) SetCSRFTokenCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "csrf_token",
		Value:    token,
		Path:     "/",
		Expires:  time.Now().Add(24 * time.Hour),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *App) GetCSRFTokenFromRequest(r *http.Request) string {
	cookie, err := r.Cookie("csrf_token")
	if err == nil && cookie.Value != "" {
		return cookie.Value
	}
	if r.Method == "POST" || r.Method == "PUT" || r.Method == "DELETE" || r.Method == "PATCH" {
		r.ParseForm()
		return r.FormValue("csrf_token")
	}
	return ""
}

func (a *App) ValidateCSRFToken(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie("csrf_token")
	if err != nil || cookie.Value == "" {
		return false
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		if err := r.ParseMultipartForm(2 << 20); err != nil {
			return false
		}
	} else if err := r.ParseForm(); err != nil {
		return false
	}
	return r.FormValue("csrf_token") == cookie.Value
}

const (
	maxTinyLen   = 20
	maxMediumLen = 52
	maxPubkeyLen = 60
	maxSmallLen  = 123
	maxLargeLen  = 2011
)

// tooLong reports whether str's rune count reaches limit.
func tooLong(str string, limit int) bool {
	return utf8.RuneCountInString(str) >= limit
}

func (a *App) CheckTinyString(str string) bool   { return tooLong(str, maxTinyLen) }
func (a *App) CheckMediumString(str string) bool { return tooLong(str, maxMediumLen) }
func (a *App) CheckPubkeyString(str string) bool { return tooLong(str, maxPubkeyLen) }
func (a *App) CheckSmallString(str string) bool  { return tooLong(str, maxSmallLen) }
func (a *App) CheckLargeString(str string) bool  { return tooLong(str, maxLargeLen) }

// 'PageData2FA' holds what to show on the 2fa activation page
type PageData2FA struct {
	Secret    string       // the manual-entry key (copy/paste) for nerds
	QRDataURI template.URL // a ready-to-use <img src="..."> value
}

// GenerateTOTP creates a new TOTP key for the user, persists the secret,
// and returns the secret string + a base64 PNG QR code data URI.
func (a *App) GenerateTOTP(userID uint64, userEmail string) (*PageData2FA, error) {
	// 1. Generate the key.
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Ironite - Cubyz Server List", // shown in the authenticator app
		AccountName: userEmail,                     // shown under the issuer
	})
	if err != nil {
		return nil, err
	}

	// 2. Persist the secret in the DB (raw base32, not hashed).
	if err := a.SaveTOTPSecret(userID, key.Secret()); err != nil {
		return nil, err
	}

	// 3. Build a PNG QR code and encode it as a data URI for the browser.
	img, err := key.Image(256, 256)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	dataURI := "data:image/png;base64," +
		base64.StdEncoding.EncodeToString(buf.Bytes())

	return &PageData2FA{
		Secret:    key.Secret(), // for the "type it in manually" folks
		QRDataURI: template.URL(dataURI),
	}, nil
}

// VerifyTOTP loads the user's stored secret and checks the submitted code.
func (a *App) VerifyTOTP(userID uint64, code string) (bool, error) {
	// 1. Load the stored secret.
	var secret string
	err := a.DB.QueryRow(
		`SELECT totp_secret FROM users WHERE id = ?`,
		userID,
	).Scan(&secret)
	if err != nil {
		if err == sql.ErrNoRows {
			return false, nil // no user
		}
		return false, err
	}
	if secret == "" {
		return false, nil // user hasn't set up 2FA
	}

	// 2. Validate the code against the secret.
	valid := totp.Validate(code, secret)
	return valid, nil
}
