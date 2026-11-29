package session

// Proxy is one plugin instance's view of the session manager: its own sessions alone
type Proxy struct {
	manager    *Manager
	instanceID string
}

func NewProxy(manager *Manager, instanceID string) *Proxy {
	return &Proxy{
		manager:    manager,
		instanceID: instanceID,
	}
}

func (p *Proxy) CreateSession(remoteAddr string, metadata map[string]any) *Session {
	if metadata == nil {
		metadata = make(map[string]any)
	}

	metadata["instance_id"] = p.instanceID

	// Set identity before publishing the session to concurrent snapshot readers.
	return p.manager.createSession(remoteAddr, p.instanceID, p.instanceID, metadata)
}

// GetSession retrieves a session if it belongs to this instance
func (p *Proxy) GetSession(sessionID string) (*Session, bool) {
	session, exists := p.manager.GetSession(sessionID)
	if !exists || session.InstanceID != p.instanceID {
		return nil, false
	}
	return session, true
}

// RemoveSession removes a session if it belongs to this instance
func (p *Proxy) RemoveSession(sessionID string) bool {
	if session, exists := p.GetSession(sessionID); exists {
		p.manager.RemoveSession(session.ID)
		return true
	}
	return false
}

// UpdateActivity updates activity for a session if it belongs to this instance
func (p *Proxy) UpdateActivity(sessionID string) bool {
	session, exists := p.GetSession(sessionID)
	if exists {
		session.touch()
	}
	return exists
}

func (p *Proxy) GetInstanceID() string {
	return p.instanceID
}
