// Copyright 2024, 2026 Tamás Gulácsi. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package imap_proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/UNO-SOFT/zlog/v2"
	"github.com/emersion/go-imap/v2"
	"go.etcd.io/bbolt"
	"golang.org/x/sync/errgroup"
)

var endian = binary.BigEndian

func newUIDMap(ctx context.Context, fileName string) (*uidMap, error) {
	logger := zlog.SFromContext(ctx)
	db, err := bbolt.Open(fileName, 0600, nil)
	if err != nil {
		return nil, fmt.Errorf("open uidMap %q: %w", fileName, err)
	}
	m := uidMap{db: db}
	tx, err := db.Begin(true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	key := []byte("V:")
	bucket, err := tx.CreateBucketIfNotExists(key)
	if err != nil {
		return nil, err
	}
	if b := bucket.Get(key); len(b) != 0 {
		m.uidValidity = endian.Uint32(b)
	} else {
		m.uidValidity = uint32(time.Now().Unix() >> 4)
		if err = bucket.Put(key, endian.AppendUint32(nil, m.uidValidity)); err != nil {
			return nil, err
		}
	}
	if logger.Enabled(ctx, slog.LevelDebug) {
		if err = tx.ForEach(func(name []byte, b *bbolt.Bucket) error {
			bName := string(name)
			logger := logger.With("bucket", bName)
			cur := b.Cursor()
			for k, v := cur.First(); len(k) != 0; k, v = cur.Next() {
				switch bName[:2] {
				case "U:":
					logger.Debug("uid2id", "uid", endian.Uint32(k), "id", string(v))
				case "M:":
					logger.Debug("id2uid", "id", string(k), "uid", endian.Uint32(v))
				case "V:":
					logger.Debug("uidValidity", "k", string(k), "uidValidity", endian.Uint32(v))
				default:
					logger.Debug("UNKNOWN", "k", string(k), "v", string(v))
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return &m, tx.Commit()
}

func (m *uidMap) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	db := m.db
	m.db = nil
	if db != nil {
		return db.Close()
	}
	return nil
}

// uidMap is a per-folder UID->msgID map
//
// The other way (msgID->UID) is the fnv1 hash of the msgID.
// So the UIDs won't change, but may collide - that's why
// we use a per-folder map, to minimize this risk.
//
// No collision for under 32k mailboxes.
type uidMap struct {
	// uid2id      map[string]map[imap.UID]string
	db          *bbolt.DB
	mu          sync.RWMutex
	uidValidity uint32
}

func (m *uidMap) uidNext(folderID string) imap.UID {
	m.mu.RLock()
	tx, err := m.db.Begin(false)
	if err != nil {
		panic(err)
	}
	defer tx.Rollback()
	var n uint32
	if U := tx.Bucket([]byte("U:" + folderID)); U != nil {
		if k, _ := U.Cursor().Last(); len(k) != 0 {
			n = endian.Uint32(k)
		}
	}
	if N := tx.Bucket([]byte("N:" + folderID)); N != nil {
		if v := N.Get([]byte("max")); len(v) != 0 && endian.Uint32(v) > n {
			n = endian.Uint32(v)
		}
	}
	m.mu.RUnlock()
	return imap.UID(n + 1)
}

func (m *uidMap) idOf(folderID string, uid imap.UID) string {
	m.mu.RLock()
	tx, err := m.db.Begin(false)
	if err != nil {
		panic(err)
	}
	defer tx.Rollback()
	bucket := tx.Bucket([]byte("U:" + folderID))
	if bucket == nil {
		panic("no folderID=" + folderID + "seen yet")
	}
	s := bucket.Get(endian.AppendUint32(nil, uint32(uid)))
	m.mu.RUnlock()
	return string(s)
}

func (m *uidMap) uidOf(folderID, msgID string) imap.UID {
	folderM := []byte("M:" + folderID)
	{
		m.mu.RLock()
		tx, err := m.db.Begin(false)
		if err != nil {
			panic(err)
		}
		M := tx.Bucket(folderM)
		var b []byte
		if M != nil {
			b = M.Get([]byte(msgID))
		}
		tx.Rollback()
		m.mu.RUnlock()
		if len(b) != 0 {
			return imap.UID(endian.Uint32(b))
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	tx, err := m.db.Begin(true)
	if err != nil {
		panic(err)
	}
	defer tx.Rollback()
	M, err := tx.CreateBucketIfNotExists(folderM)
	if err != nil {
		panic(err)
	}
	if b := M.Get([]byte(msgID)); len(b) != 0 {
		return imap.UID(endian.Uint32(b))
	}
	folderU := []byte("U:" + folderID)
	U, err := tx.CreateBucketIfNotExists(folderU)
	if err != nil {
		panic(err)
	}
	var uid uint32
	if N, err := tx.CreateBucketIfNotExists([]byte("N:" + folderID)); err == nil {
		if v := N.Get([]byte("max")); len(v) != 0 {
			uid = endian.Uint32(v)
		}
	}
	if k, _ := U.Cursor().Last(); len(k) != 0 && endian.Uint32(k) > uid {
		uid = endian.Uint32(k)
	}
	uid++
	k := endian.AppendUint32(nil, uid)
	if err = M.Put([]byte(msgID), k); err != nil {
		panic(err)
	}
	if err = U.Put(k, []byte(msgID)); err != nil {
		panic(err)
	}
	N, err := tx.CreateBucketIfNotExists([]byte("N:" + folderID))
	if err != nil {
		panic(err)
	}
	if err = N.Put([]byte("max"), k); err != nil {
		panic(err)
	}
	if err = tx.Commit(); err != nil {
		panic(err)
	}
	return imap.UID(uid)
}

// seqOf returns the 1-based sequence number of the UID in the folder,
// according to the current U: bucket ordering.
func (m *uidMap) seqOf(folderID string, uid imap.UID) uint32 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tx, err := m.db.Begin(false)
	if err != nil {
		panic(err)
	}
	defer tx.Rollback()
	U := tx.Bucket([]byte("U:" + folderID))
	if U == nil {
		return 0
	}
	var seq uint32
	cur := U.Cursor()
	for k, _ := cur.First(); len(k) != 0; k, _ = cur.Next() {
		seq++
		if endian.Uint32(k) == uint32(uid) {
			return seq
		}
	}
	return 0
}

// remove drops the UID from the active U: bucket while keeping the high-water
// mark so UIDs are never reused.
func (m *uidMap) remove(folderID string, uid imap.UID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tx, err := m.db.Begin(true)
	if err != nil {
		panic(err)
	}
	defer tx.Rollback()
	if U := tx.Bucket([]byte("U:" + folderID)); U != nil {
		if err := U.Delete(endian.AppendUint32(nil, uint32(uid))); err != nil {
			panic(err)
		}
	}
	if err := tx.Commit(); err != nil {
		panic(err)
	}
}

func (m *uidMap) forNumSet(ctx context.Context,
	folderID string, numSet imap.NumSet, full bool,
	fetchFolder func(context.Context) error,
	f func(context.Context, string) error,
) error {
	if fetchFolder != nil {
		if fetched, err := func() (bool, error) {
			m.mu.RLock()
			defer m.mu.RUnlock()
			tx, err := m.db.Begin(false)
			if err != nil {
				return false, err
			}
			defer tx.Rollback()
			return tx.Bucket([]byte("U:"+folderID)) != nil, nil
		}(); err != nil {
			return err
		} else if !fetched {
			if err := fetchFolder(ctx); err != nil {
				return err
			}
		}
	}
	type pair struct {
		MsgID string
		UID   uint32
	}
	var ids []pair
	if err := func() error {
		m.mu.RLock()
		defer m.mu.RUnlock()
		tx, err := m.db.Begin(false)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		bucket := tx.Bucket([]byte("U:" + folderID))
		if bucket == nil {
			return nil
		}
		cur := bucket.Cursor()
		for k, v := cur.First(); len(k) != 0 && len(v) != 0; k, v = cur.Next() {
			if len(k) == 0 || len(v) == 0 {
				break
			}
			ids = append(ids, pair{
				UID: endian.Uint32(k), MsgID: string(v),
			})
		}
		return nil
	}(); err != nil {
		return err
	}

	var next func() (string, bool)
	if ss, ok := numSet.(imap.SeqSet); ok {
		max := uint32(len(ids))
		concrete := make(imap.SeqSet, 0, len(ss))
		for _, r := range ss {
			start, stop := r.Start, r.Stop
			if start == 0 {
				start = max
			}
			if stop == 0 {
				stop = max
			}
			concrete.AddRange(start, stop)
		}
		nums, _ := concrete.Nums()
		next = func() (string, bool) {
			for len(nums) != 0 {
				n := nums[0]
				nums = nums[1:]
				if n >= 1 && int(n) <= len(ids) {
					return ids[n-1].MsgID, true
				}
			}
			return "", false
		}
	} else if us, ok := numSet.(imap.UIDSet); ok {
		var max imap.UID
		byUID := make(map[imap.UID]string, len(ids))
		for _, p := range ids {
			byUID[imap.UID(p.UID)] = p.MsgID
			if imap.UID(p.UID) > max {
				max = imap.UID(p.UID)
			}
		}
		var uids []imap.UID
		for _, r := range us {
			start, stop := r.Start, r.Stop
			if start == 0 {
				start = max
			}
			if stop == 0 {
				stop = max
			}
			for u := start; u <= stop; u++ {
				uids = append(uids, u)
			}
		}
		next = func() (string, bool) {
			for len(uids) != 0 {
				u := uids[0]
				uids = uids[1:]
				if id := byUID[u]; id != "" {
					return id, true
				}
			}
			return "", false
		}
	}

	grp := new(errgroup.Group)
	if !full {
		grp, ctx = errgroup.WithContext(ctx)
	}
	grp.SetLimit(16)
	for id, cont := next(); cont; id, cont = next() {
		if id != "" {
			grp.Go(func() error {
				return f(ctx, id)
			})
		}
		if !cont {
			break
		}
	}
	return grp.Wait()
}
