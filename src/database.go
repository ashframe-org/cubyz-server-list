package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/crypto/bcrypt"
	"strconv"
	"strings"
	"time"
)

const AdminUsersPerPage = 20
const ServersPerPage = 5
const AdminServersPerPage = 20

/**
This file contains:

--- Users ---
- CreateUser(u User) (int64, error)
- GetUser(id uint64) (*User, error)
- UpdateUserProfile(u User) error
- UpdateUser(u User) error
- DeleteUser(id uint64) error
- GetServersByUser(userID uint64) ([]Server, error)
- UserExists(id uint64) (bool, error)
- GetUserIDByUsername(username string) (uint64, error)

--- Passwords ---
- HashPassword(password string) (string, error)
- CheckPassword(hash, password string) (bool, error)
- CheckPasswordDB(userID uint64, password string) (bool, error)

--- Session Tokens ---
- GenerateSessionToken() (string, error)
- SetSessionToken(userID uint64, token string, expires time.Time) error
- CheckSessionToken(userID uint64, token string) (bool, error)
- GetUIDFromToken(sessionToken string) (uint64, error)
**/

/** USERS **/

func (a *App) CreateUser(u User) (int64, error) {
	hash, err := a.HashPassword(u.Password)
	if err != nil {
		return 0, err
	}

	res, err := a.DB.Exec(
		"INSERT INTO users(username,password,date_created) VALUES (?,?,?)",
		u.Username, hash, time.Now(),
	)
	if err != nil {
		return 0, err
	}

	return res.LastInsertId()
}

func (a *App) GetUser(id uint64) (*User, error) {
	var u User
	var profilePictureURL, description, pronouns, pubkey, privLevel, totpSecret sql.NullString
	var sessionToken sql.NullString
	var sessionTokenExpires sql.NullTime

	err := a.DB.QueryRow(
		`SELECT id,username,password,date_created,session_token,session_token_expires,
			profile_picture_url, description, pronouns, pubkey, priv_level, account_suspended, totp_secret
		 FROM users WHERE id=?`,
		id,
	).Scan(
		&u.ID,
		&u.Username,
		&u.Password,
		&u.DateCreated,
		&sessionToken,
		&sessionTokenExpires,
		&profilePictureURL,
		&description,
		&pronouns,
		&pubkey,
		&privLevel,
		&u.AccountSuspended,
		&totpSecret,
	)

	u.SessionToken = sessionToken.String
	u.SessionTokenExpires = sessionTokenExpires.Time
	u.ProfilePictureURL = profilePictureURL.String
	u.Description = description.String
	u.Pronouns = pronouns.String
	u.Pubkey = pubkey.String
	u.PrivLevel = privLevel.String
	u.TOTPSecret = totpSecret.String

	return &u, err
}

func (a *App) UpdateUserProfile(u User) error {
	_, err := a.DB.Exec(
		`UPDATE users SET username=?, profile_picture_url=?, description=?, pronouns=? WHERE id=?`,
		u.Username, u.ProfilePictureURL, u.Description, u.Pronouns, u.ID,
	)
	return err
}

func (a *App) UpdateUserPubkey(id uint64, pubkey string) error {
	_, err := a.DB.Exec(
		`UPDATE users SET pubkey=? WHERE id=?`,
		pubkey, id,
	)
	return err
}

func (a *App) UpdateUserPass(id uint64, password string) error {
	_, err := a.DB.Exec(
		`UPDATE users SET password=? WHERE id=?`,
		password, id,
	)
	return err
}

func (a *App) UpdateUser(u User) error {
	_, err := a.DB.Exec(
		`UPDATE users SET username=? WHERE id=?`,
		u.Username, u.ID,
	)
	return err
}

func (a *App) LogoutUser(u User) error {
	_, err := a.DB.Exec(
		`UPDATE users SET session_token = NULL WHERE id = ?`,
		u.ID,
	)
	return err
}

func (a *App) DeleteUser(id uint64) error {
	_, err := a.DB.Exec("DELETE FROM users WHERE id=?", id)
	return err
}

func (a *App) UserExists(id uint64) (bool, error) {
	var exists bool

	err := a.DB.QueryRow(
		"SELECT EXISTS(SELECT 1 FROM users WHERE id=?)",
		id,
	).Scan(&exists)

	if err != nil {
		return false, err
	}

	return exists, nil
}

func (a *App) GetUserIDByUsername(username string) (uint64, error) {
	var id uint64

	err := a.DB.QueryRow(
		"SELECT id FROM users WHERE username=?",
		username,
	).Scan(&id)

	if err != nil {
		return 0, err
	}

	return id, nil
}

/** PASSWORDS **/

func (a *App) HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(b), err
}

func (a *App) CheckPassword(hash, password string) (bool, error) {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	if err != nil {
		return false, err
	}

	return true, nil
}

func (a *App) CheckPasswordDB(userID uint64, password string) (bool, error) {
	var hash string

	err := a.DB.QueryRow(
		"SELECT password FROM users WHERE id=?",
		userID,
	).Scan(&hash)

	if err != nil {
		return false, err
	}

	ok, err := a.CheckPassword(hash, password)
	if err != nil {
		return false, err
	}

	if !ok {
		return false, nil
	}

	return true, nil
}

/** SESSION TOKENS **/

func (a *App) GenerateSessionToken() (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (a *App) SetSessionToken(userID uint64, token string, expires time.Time) error {
	_, err := a.DB.Exec(
		"UPDATE users SET session_token=?, session_token_expires=? WHERE id=?",
		token, expires, userID,
	)
	return err
}

func (a *App) CheckSessionToken(userID uint64, token string) (bool, error) {
	var stored sql.NullString
	var expires sql.NullTime

	err := a.DB.QueryRow(
		"SELECT session_token, session_token_expires FROM users WHERE id=?",
		userID,
	).Scan(&stored, &expires)
	if err != nil {
		return false, err
	}

	if !stored.Valid || stored.String != token {
		return false, nil
	}

	return expires.Valid && time.Now().Before(expires.Time), nil
}

func (a *App) GetUIDFromToken(sessionToken string) (uint64, error) {
	var uid string // converted to uint64 on at the bottom

	err := a.DB.QueryRow(
		`select id from users where session_token=?;`,
		sessionToken,
	).Scan(&uid)

	if err != nil {
		return 0, err
	}

	// conversions
	var converted uint64
	converted, err = strconv.ParseUint(uid, 10, 64)
	if err != nil {
		return 0, errors.New("failed to convert uid to an uint64: " + err.Error())
	}

	return converted, nil
}

/** SERVERS **/

func (a *App) CreateServer(s Server) (int64, error) {
	res, err := a.DB.Exec(
		`INSERT INTO servers (
			name, description, xml_feed_link, ip, playercount, owner_id,
			gamemodes, version, languages, requires_mods, website_url, chat_url, verified
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, TRUE)`,
		s.Name,
		s.Description,
		s.XMLFeedLink,
		s.IP,
		s.PlayerCount,
		s.OwnerID,
		s.Gamemodes,
		s.Version,
		s.Languages,
		s.RequiresMods,
		s.WebsiteURL,
		s.ChatURL,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (a *App) GetServer(id uint64) (*Server, error) {
	var s Server
	var description, xmlFeedLink, ip, gamemodes, version, languages, websiteURL, chatURL, iconURL sql.NullString
	var lastSpark sql.NullTime

	err := a.DB.QueryRow(
		`SELECT id, name, description, xml_feed_link, ip, playercount, owner_id,
			gamemodes, version, languages, requires_mods, website_url, chat_url, icon_url, verified, last_spark
		 FROM servers WHERE id=?`,
		id,
	).Scan(
		&s.ID,
		&s.Name,
		&description,
		&xmlFeedLink,
		&ip,
		&s.PlayerCount,
		&s.OwnerID,
		&gamemodes,
		&version,
		&languages,
		&s.RequiresMods,
		&websiteURL,
		&chatURL,
		&iconURL,
		&s.Verified,
		&lastSpark,
	)
	if err != nil {
		return nil, err
	}

	s.Description = description.String
	s.XMLFeedLink = xmlFeedLink.String
	s.IP = ip.String
	s.Gamemodes = gamemodes.String
	s.Version = version.String
	s.Languages = languages.String
	s.WebsiteURL = websiteURL.String
	s.ChatURL = chatURL.String
	s.IconURL = iconURL.String
	s.LastSpark = lastSpark.Time

	return &s, nil
}

func (a *App) GetServersByUser(userID uint64) ([]Server, error) {
	rows, err := a.DB.Query(
		"SELECT id FROM servers WHERE owner_id=?",
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var servers []Server
	for rows.Next() {
		var id uint64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}

		s, err := a.GetServer(id)
		if err != nil {
			return nil, err
		}

		servers = append(servers, *s)
	}

	return servers, nil
}

func (a *App) UpdateServer(s Server) error {
	_, err := a.DB.Exec(
		`UPDATE servers SET
			name = ?,
			description = ?,
			xml_feed_link = ?,
			ip = ?,
			gamemodes = ?,
			version = ?,
			languages = ?,
			requires_mods = ?,
			website_url = ?,
			chat_url = ?,
			icon_url = ?,
			verified = TRUE
		 WHERE id = ? AND owner_id = ?`,
		s.Name,
		s.Description,
		s.XMLFeedLink,
		s.IP,
		s.Gamemodes,
		s.Version,
		s.Languages,
		s.RequiresMods,
		s.WebsiteURL,
		s.ChatURL,
		s.IconURL,
		s.ID,
		s.OwnerID,
	)
	return err
}

func (a *App) UpdateServerIcon(id, ownerID uint64, iconURL string) error {
	_, err := a.DB.Exec(
		`UPDATE servers SET icon_url = ? WHERE id = ? AND owner_id = ?`,
		iconURL, id, ownerID,
	)
	return err
}

func (a *App) DeleteServer(id, ownerID uint64) error {
	_, err := a.DB.Exec(`DELETE FROM servers WHERE id = ? AND owner_id = ?`, id, ownerID)
	return err
}

func (a *App) ListServers(f ServerFilter) ([]Server, error) {
	query := `SELECT s.id FROM servers s
		JOIN users u ON u.id = s.owner_id
		WHERE u.account_suspended = FALSE AND s.verified = TRUE`
	var args []any // someone put 'interface{}' here like it's 2012

	if f.Search != "" {
		query += " AND (s.name LIKE ? OR s.description LIKE ?)"
		args = append(args, "%"+f.Search+"%", "%"+f.Search+"%")
	}
	if f.Version != "" && f.Version != "Any" {
		query += " AND s.version = ?"
		args = append(args, f.Version)
	}
	if f.MinPlayers > 0 {
		query += " AND s.playercount >= ?"
		args = append(args, f.MinPlayers)
	}
	if f.MaxPlayers > 0 {
		query += " AND s.playercount <= ?"
		args = append(args, f.MaxPlayers)
	}

	for _, gm := range f.Gamemodes {
		query += " AND s.gamemodes LIKE ?"
		args = append(args, "%"+strings.TrimSpace(gm)+"%")
	}
	for _, lang := range f.Languages {
		query += " AND s.languages LIKE ?"
		args = append(args, "%"+strings.TrimSpace(lang)+"%")
	}
	if f.RequiresMods {
		query += " AND s.requires_mods = 1"
	}

	switch f.Sort {
	case "newest":
		query += " ORDER BY s.id DESC"
	case "name":
		query += " ORDER BY s.name ASC"
	default:
		query += " ORDER BY s.playercount DESC"
	}

	rows, err := a.DB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []uint64
	for rows.Next() {
		var id uint64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var servers []Server
	for _, id := range ids {
		s, err := a.GetServer(id)
		if err != nil {
			return nil, err
		}

		if f.Status == "online" && !a.IsServerOnline(s.ID) {
			continue
		}
		if f.Status == "offline" && a.IsServerOnline(s.ID) {
			continue
		}

		servers = append(servers, *s)
	}

	return servers, nil
}

func (a *App) IsUserAdmin(uid uint64) (bool, error) {
	const query = `
        SELECT EXISTS(
            SELECT 1 FROM users
            WHERE id = ? AND priv_level = 'admin'
        )
    `

	var isAdmin bool
	err := a.DB.QueryRow(query, uid).Scan(&isAdmin)
	if err != nil {
		return false, err
	}

	return isAdmin, nil
}

// ListUsersAdmin returns one page of users with aggregated stats, plus the
// total number of users matching the search (for pagination).
func (a *App) ListUsersAdmin(f UserFilter, perPage int) ([]AdminUserRow, int, error) {
	// Whitelist sort columns to avoid SQL injection.
	orderBy := "online_players DESC"
	switch f.Sort {
	case "servers":
		orderBy = "server_count DESC"
	case "tokens":
		orderBy = "token_count DESC"
	case "newest":
		orderBy = "u.date_created DESC"
	case "oldest":
		orderBy = "u.date_created ASC"
	case "username":
		orderBy = "u.username ASC"
	case "players", "":
		orderBy = "online_players DESC"
	case "suspended":
		orderBy = "u.account_suspended DESC"
	}
	// Deterministic tie-breaker so paging is stable.
	orderBy += ", u.id ASC"

	if perPage < 1 {
		perPage = AdminUsersPerPage
	}
	if f.Page < 1 {
		f.Page = 1
	}
	offset := (f.Page - 1) * perPage

	search := "%" + f.Search + "%"

	// Total count (for pagination) matching the same search filter.
	var total int
	if err := a.DB.QueryRow(
		"SELECT COUNT(*) FROM users WHERE username LIKE ?",
		search,
	).Scan(&total); err != nil {
		return nil, 0, err
	}

	query := fmt.Sprintf(`
	SELECT
		u.id,
		u.username,
		u.date_created,
		u.priv_level,
		u.account_suspended,
		COUNT(DISTINCT s.id) AS server_count,
		CAST(COALESCE(SUM(
			CASE WHEN s.last_spark >= (NOW() - INTERVAL 1 HOUR)
			     THEN s.playercount ELSE 0 END
		), 0) AS UNSIGNED) AS online_players,
		(SELECT COUNT(*) FROM api_tokens t WHERE t.owner_id = u.id) AS token_count
	FROM users u
	LEFT JOIN servers s ON s.owner_id = u.id
	WHERE u.username LIKE ?
	GROUP BY u.id, u.username, u.date_created, u.priv_level, u.account_suspended
	ORDER BY %s
	LIMIT ? OFFSET ?`, orderBy)

	rows, err := a.DB.Query(query, search, perPage, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var users []AdminUserRow
	for rows.Next() {
		var row AdminUserRow
		var privLevel sql.NullString
		if err := rows.Scan(
			&row.ID,
			&row.Username,
			&row.DateCreated,
			&privLevel,
			&row.Suspended,
			&row.ServerCount,
			&row.OnlinePlayers,
			&row.TokenCount,
		); err != nil {
			return nil, 0, err
		}
		row.PrivLevel = privLevel.String
		users = append(users, row)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	return users, total, nil
}

// SetUserSuspended sets a user's suspension status. Suspending also clears
// their session token so any active session is terminated immediately.
func (a *App) SetUserSuspended(id uint64, suspended bool) error {
	if suspended {
		_, err := a.DB.Exec(
			`UPDATE users SET account_suspended = TRUE, session_token = NULL WHERE id = ?`,
			id,
		)
		return err
	}
	_, err := a.DB.Exec(
		`UPDATE users SET account_suspended = FALSE WHERE id = ?`,
		id,
	)
	return err
}

// IsUserSuspended reports whether the given user account is suspended.
func (a *App) IsUserSuspended(id uint64) (bool, error) {
	var suspended bool
	err := a.DB.QueryRow(
		`SELECT account_suspended FROM users WHERE id = ?`,
		id,
	).Scan(&suspended)
	return suspended, err
}

// ListServersAdmin returns every server matching the filter, for the admin
// panel. Unlike ListServers it does NOT exclude servers owned by suspended
// users, so admins retain full visibility. Sort/search happen in SQL; the
// online/offline status filter is applied by the caller via IsServerOnline.
func (a *App) ListServersAdmin(f ServerFilter) ([]Server, error) {
	query := `SELECT id FROM servers`
	var args []any

	if f.Search != "" {
		query += " WHERE (name LIKE ? OR description LIKE ?)"
		args = append(args, "%"+f.Search+"%", "%"+f.Search+"%")
	}

	switch f.Sort {
	case "name":
		query += " ORDER BY name ASC"
	default: // "players" and anything unrecognised
		query += " ORDER BY playercount DESC"
	}
	// Deterministic tie-breaker so paging is stable.
	query += ", id ASC"

	rows, err := a.DB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []uint64
	for rows.Next() {
		var id uint64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var servers []Server
	for _, id := range ids {
		s, err := a.GetServer(id)
		if err != nil {
			return nil, err
		}
		servers = append(servers, *s)
	}
	return servers, nil
}

// saves the secret against the user row.
func (a *App) SaveTOTPSecret(userID uint64, secret string) error {
	_, err := a.DB.Exec(
		`UPDATE users SET totp_secret = ? WHERE id = ?`,
		secret, userID,
	)
	return err
}

// DoesUserHave2FA reports whether the given user has a TOTP secret stored
// (i.e. 2FA has been set up). Returns true if the secret exists and
// is non-empty, false otherwise.
func (a *App) DoesUserHave2FA(userID uint64) (bool, error) {
	var secret sql.NullString
	err := a.DB.QueryRow(
		`SELECT totp_secret FROM users WHERE id = ?`,
		userID,
	).Scan(&secret)
	if err != nil {
		if err == sql.ErrNoRows {
			return false, nil // no such user
		}
		return false, err
	}

	// Valid == false means the column was NULL.
	// Also treat an empty string as "not set".
	return secret.Valid && secret.String != "", nil
}

func (a *App) IsServerOwnedByUser(serverID uint64, uid uint64) (bool, error) {
	var owned bool
	err := a.DB.QueryRow(
		"SELECT EXISTS(SELECT 1 FROM servers WHERE id = ? AND owner_id = ?)",
		serverID, uid,
	).Scan(&owned)
	if err != nil {
		return false, err
	}
	return owned, nil
}
