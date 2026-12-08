package store

import (
	"context"
	"strings"
)

// Reencrypt opens every sealed secret with open and reseals it with seal, in one transaction.
func (s *Store) Reencrypt(ctx context.Context, open func(string) (string, error), seal func(string) (string, error)) (int, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n := 0
	conv := func(v string) (string, error) {
		if v == "" {
			return "", nil
		}
		prefix := ""
		if strings.HasPrefix(v, "pending_totp_") {
			prefix, v = "pending_totp_", strings.TrimPrefix(v, "pending_totp_")
		}
		p, err := open(v)
		if err != nil {
			return "", err
		}
		out, err := seal(p)
		n++
		return prefix + out, err
	}
	type job struct {
		table, idCol string
		cols         []string
	}
	for _, j := range []job{
		{"credentials", "id", []string{"community_enc", "auth_pass_enc", "priv_pass_enc"}},
		{"channels", "id", []string{"url_enc"}},
		{"users", "id", []string{"totp_secret"}},
	} {
		rows, err := tx.QueryContext(ctx, "SELECT "+j.idCol+","+strings.Join(j.cols, ",")+" FROM "+j.table)
		if err != nil {
			return 0, err
		}
		type rec struct {
			id   int64
			vals []string
		}
		var recs []rec
		for rows.Next() {
			r := rec{vals: make([]string, len(j.cols))}
			dst := []any{&r.id}
			for i := range r.vals {
				dst = append(dst, &r.vals[i])
			}
			if err := rows.Scan(dst...); err != nil {
				rows.Close()
				return 0, err
			}
			recs = append(recs, r)
		}
		rows.Close()
		for _, r := range recs {
			args := []any{}
			sets := []string{}
			for i, c := range j.cols {
				v, err := conv(r.vals[i])
				if err != nil {
					return 0, err
				}
				sets = append(sets, c+"=?")
				args = append(args, v)
			}
			args = append(args, r.id)
			if _, err := tx.ExecContext(ctx, "UPDATE "+j.table+" SET "+strings.Join(sets, ",")+" WHERE "+j.idCol+"=?", args...); err != nil {
				return 0, err
			}
		}
	}
	return n, tx.Commit()
}
