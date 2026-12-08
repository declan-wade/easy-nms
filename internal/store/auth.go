package store

import (
	"context"
	"database/sql"
	"strings"
)

type User struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"` // admin | viewer
	TOTPSecret   string `json:"-"`    // sealed
	TOTPEnabled  bool   `json:"totp_enabled"`
	CreatedAt    int64  `json:"created_at"`
}

func scanUser(r interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	if err := r.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.TOTPSecret, &u.CreatedAt); err != nil {
		return nil, err
	}
	u.TOTPEnabled = u.TOTPSecret != "" && !strings.HasPrefix(u.TOTPSecret, "pending_totp_")
	return u, nil
}

const userCols = `id,username,password_hash,role,totp_secret,created_at`

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, u *User) error {
	u.CreatedAt = now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO users(username,password_hash,role,totp_secret,created_at) VALUES(?,?,?,?,?)`, u.Username, u.PasswordHash, u.Role, u.TOTPSecret, u.CreatedAt)
	if err != nil {
		return err
	}
	u.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateUser(ctx context.Context, u *User) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET username=?,password_hash=?,role=?,totp_secret=? WHERE id=?`, u.Username, u.PasswordHash, u.Role, u.TOTPSecret, u.ID)
	return err
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM users WHERE id=?`, id)
	return err
}

func (s *Store) GetUser(ctx context.Context, id int64) (*User, error) {
	u, err := scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *Store) GetUserByName(ctx context.Context, name string) (*User, error) {
	u, err := scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username=?`, name))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin'`).Scan(&n)
	return n, err
}

// ---------- sessions ----------

type Session struct {
	TokenHash string
	UserID    int64
	CSRF      string
	ExpiresAt int64
}

func (s *Store) CreateSession(ctx context.Context, se *Session) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO sessions(token_hash,user_id,csrf,expires_at) VALUES(?,?,?,?)`, se.TokenHash, se.UserID, se.CSRF, se.ExpiresAt)
	return err
}

func (s *Store) GetSession(ctx context.Context, hash string) (*Session, error) {
	se := &Session{}
	err := s.DB.QueryRowContext(ctx, `SELECT token_hash,user_id,csrf,expires_at FROM sessions WHERE token_hash=? AND expires_at>?`, hash, now()).Scan(&se.TokenHash, &se.UserID, &se.CSRF, &se.ExpiresAt)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return se, err
}

func (s *Store) TouchSession(ctx context.Context, hash string, exp int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE sessions SET expires_at=? WHERE token_hash=?`, exp, hash)
	return err
}

func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, hash)
	return err
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}

func (s *Store) PruneSessions(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at<?`, now())
	return err
}

// ---------- API tokens ----------

type APIToken struct {
	ID         int64  `json:"id"`
	UserID     int64  `json:"user_id"`
	Name       string `json:"name"`
	TokenHash  string `json:"-"`
	Scope      string `json:"scope"` // read | write
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
}

func (s *Store) CreateToken(ctx context.Context, t *APIToken) error {
	res, err := s.DB.ExecContext(ctx, `INSERT INTO api_tokens(user_id,name,token_hash,scope,created_at) VALUES(?,?,?,?,?)`, t.UserID, t.Name, t.TokenHash, t.Scope, now())
	if err != nil {
		return err
	}
	t.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) GetTokenByHash(ctx context.Context, hash string) (*APIToken, error) {
	t := &APIToken{}
	err := s.DB.QueryRowContext(ctx, `SELECT id,user_id,name,token_hash,scope,created_at,last_used_at FROM api_tokens WHERE token_hash=?`, hash).Scan(&t.ID, &t.UserID, &t.Name, &t.TokenHash, &t.Scope, &t.CreatedAt, &t.LastUsedAt)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err == nil {
		_, _ = s.DB.ExecContext(ctx, `UPDATE api_tokens SET last_used_at=? WHERE id=?`, now(), t.ID)
	}
	return t, err
}

func (s *Store) ListTokens(ctx context.Context, userID int64) ([]*APIToken, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,user_id,name,token_hash,scope,created_at,last_used_at FROM api_tokens WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*APIToken{}
	for rows.Next() {
		t := &APIToken{}
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.TokenHash, &t.Scope, &t.CreatedAt, &t.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteToken(ctx context.Context, userID, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM api_tokens WHERE id=? AND user_id=?`, id, userID)
	return err
}
