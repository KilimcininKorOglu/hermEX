package objectstore

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"hermex/internal/conversation"
	"hermex/internal/mapi"
)

var (
	errBadConversationID  = errors.New("objectstore: conversation id must be 16 bytes")
	errInvalidTargetFldID = errors.New("objectstore: destination folder id must be positive")
)

func conversationActionKey(convID []byte) (string, error) {
	if len(convID) != 16 {
		return "", errBadConversationID
	}
	return hex.EncodeToString(convID), nil
}

func decodeConversationActions(raw string) (map[string]int64, error) {
	if raw == "" {
		return map[string]int64{}, nil
	}
	var m map[string]int64
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, fmt.Errorf("objectstore: decode conversation actions: %w", err)
	}
	if m == nil {
		return map[string]int64{}, nil
	}
	return m, nil
}

func (s *Store) loadConversationActions() (map[string]int64, error) {
	props, err := s.GetStoreProperties(mapi.PrConversationActions)
	if err != nil {
		return nil, err
	}
	raw := ""
	if v, ok := props.Get(mapi.PrConversationActions); ok {
		if str, ok := v.(string); ok {
			raw = str
		}
	}
	return decodeConversationActions(raw)
}

// SetConversationAlwaysMove stores or updates the persistent destination folder
// for all future messages arriving in convID.
func (s *Store) SetConversationAlwaysMove(convID []byte, dstFolderID int64) error {
	key, err := conversationActionKey(convID)
	if err != nil {
		return err
	}
	if dstFolderID <= 0 {
		return errInvalidTargetFldID
	}
	return s.updateStoreString(mapi.PrConversationActions, func(raw string) (string, bool, error) {
		m, decErr := decodeConversationActions(raw)
		if decErr != nil {
			return "", false, decErr
		}
		if cur, ok := m[key]; ok && cur == dstFolderID {
			return "", false, nil
		}
		m[key] = dstFolderID
		out, encErr := json.Marshal(m)
		if encErr != nil {
			return "", false, fmt.Errorf("objectstore: encode conversation actions: %w", encErr)
		}
		return string(out), true, nil
	})
}

// GetConversationAlwaysMove returns the persistent destination folder configured
// for convID, or ok=false when no rule exists.
func (s *Store) GetConversationAlwaysMove(convID []byte) (int64, bool, error) {
	key, err := conversationActionKey(convID)
	if err != nil {
		return 0, false, err
	}
	m, err := s.loadConversationActions()
	if err != nil {
		return 0, false, err
	}
	dst, ok := m[key]
	return dst, ok, nil
}

// DeleteConversationAlwaysMove removes any persistent MoveAlways rule for convID.
func (s *Store) DeleteConversationAlwaysMove(convID []byte) error {
	key, err := conversationActionKey(convID)
	if err != nil {
		return err
	}
	return s.updateStoreString(mapi.PrConversationActions, func(raw string) (string, bool, error) {
		m, decErr := decodeConversationActions(raw)
		if decErr != nil {
			return "", false, decErr
		}
		if _, ok := m[key]; !ok {
			return "", false, nil
		}
		delete(m, key)
		out, encErr := json.Marshal(m)
		if encErr != nil {
			return "", false, fmt.Errorf("objectstore: encode conversation actions: %w", encErr)
		}
		return string(out), true, nil
	})
}

func (s *Store) validNoteMoveTarget(folderID int64) (bool, error) {
	exists, err := s.FolderExists(folderID)
	if err != nil || !exists {
		return false, err
	}
	props, err := s.GetFolderProperties(folderID, mapi.PrContainerClass)
	if err != nil {
		return false, err
	}
	class, ok := props.Get(mapi.PrContainerClass)
	if !ok {
		return true, nil
	}
	cls, _ := class.(string)
	return cls == "" || cls == mapi.ContainerClassNote, nil
}

// ApplyConversationAlwaysMove moves a just-delivered Inbox message when its
// conversation has an active MoveAlways rule targeting an existing IPF.Note
// folder other than Inbox. Returns moved=true when the message was moved.
func (s *Store) ApplyConversationAlwaysMove(m MessageInfo) (bool, error) {
	rules, err := s.loadConversationActions()
	if err != nil || len(rules) == 0 {
		return false, err
	}
	threading, err := s.ConversationThreading([]int64{m.ID})
	if err != nil {
		return false, err
	}
	th := threading[m.ID]
	convID := conversation.Resolve(th.ConversationID, th.References, th.InReplyTo, th.MessageID, m.Subject)
	dstFolderID, ok := rules[hex.EncodeToString(convID)]
	if !ok || dstFolderID <= 0 || dstFolderID == int64(mapi.PrivateFIDInbox) {
		return false, nil
	}
	valid, err := s.validNoteMoveTarget(dstFolderID)
	if err != nil || !valid {
		return false, err
	}
	if _, err := s.MoveMessage(int64(mapi.PrivateFIDInbox), m.UID, dstFolderID); err != nil {
		return false, err
	}
	return true, nil
}
