package ikev2

import (
	"context"
	"slices"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const clientMobilityBudget = 4500 * time.Millisecond

func (s *clientSession) startMobility(restart bool) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed || s.mobilityCancel != nil && !restart {
		return
	}
	if s.mobilityCancel != nil {
		s.mobilityCancel()
	}
	s.mobilityGeneration++
	generation := s.mobilityGeneration
	ctx, cancel := context.WithTimeout(s.ctx, clientMobilityBudget)
	s.mobilityCancel = cancel
	s.mobilityWait.Go(func() {
		s.probeMobility(ctx, generation)
	})
}

func (s *clientSession) mobilityActive() bool {
	s.access.Lock()
	defer s.access.Unlock()
	return s.mobilityCancel != nil
}

func (s *clientSession) probeMobility(ctx context.Context, generation uint64) {
	c := s.client
	peer := s.peer.Load()
	defer func() {
		s.access.Lock()
		if s.mobilityGeneration == generation {
			s.mobilityCancel()
			s.mobilityCancel = nil
		}
		s.access.Unlock()
	}()
	status := peer.status()
	if !status.mobike {
		s.fail(E.Cause1(errClientMobilityFailed, errMOBIKEUnsupported))
		return
	}
	s.access.Lock()
	current := s.currentPath
	s.access.Unlock()
	traits := current.traits()
	first := current.destination()
	first.Port = 0
	if traits.peer.IsValid() {
		first = M.SocksaddrFrom(traits.peer.Addr(), 0)
	}
	destinations := []M.Socksaddr{first}
	for _, address := range status.additionalAddresses {
		destination := M.SocksaddrFrom(address.Unmap(), 0)
		if !slices.Contains(destinations, destination) {
			destinations = append(destinations, destination)
		}
	}
	needsResolve := c.dialer.server.IsDomain() && !first.IsDomain()
	deadline, _ := ctx.Deadline()
	var lastErr error
	for index := 0; ; index++ {
		if index >= len(destinations) {
			if !needsResolve || ctx.Err() != nil {
				break
			}
			needsResolve = false
			resolved, err := c.dialer.resolve(ctx)
			if err != nil {
				if lastErr == nil {
					lastErr = err
				}
				break
			}
			for _, destination := range resolved {
				destination.Port = 0
				if !slices.Contains(destinations, destination) {
					destinations = append(destinations, destination)
				}
			}
			if index >= len(destinations) {
				break
			}
		}
		destination := destinations[index]
		candidate, err := c.dialer.dial(ctx, destination, traits.transport)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		s.access.Lock()
		if s.closed || s.mobilityGeneration != generation {
			s.access.Unlock()
			_ = candidate.close()
			return
		}
		s.paths = append(s.paths, candidate)
		s.readerWait.Go(func() {
			candidate.serve(s, c.readOptions)
		})
		result := make(chan error, 1)
		s.candidate = candidate
		s.candidateResult = result
		s.access.Unlock()
		peer.migrate(candidate)
		remaining := len(destinations) - index
		if needsResolve {
			remaining++
		}
		probeTimeout := min(time.Until(deadline)/time.Duration(remaining), c.runtime.requestTimeout/2)
		timer := time.NewTimer(max(probeTimeout, 1))
		select {
		case err = <-result:
		case <-timer.C:
			_ = candidate.close()
			select {
			case err = <-result:
			case <-ctx.Done():
				err = ctx.Err()
			}
			if err != nil {
				err = E.New("no response from ", clientPathRemote(candidate))
			}
		case <-ctx.Done():
			err = ctx.Err()
		}
		timer.Stop()
		if err == nil {
			c.logger.InfoContext(s.ctx, "IKEv2 path migrated to ", clientPathRemote(candidate))
			c.signalStateChanged()
			return
		}
		s.access.Lock()
		promoted := s.currentPath == candidate
		if s.candidate == candidate {
			s.candidate = nil
			s.candidateResult = nil
		}
		s.access.Unlock()
		if promoted {
			return
		}
		s.closePath(candidate)
		lastErr = err
		c.logger.DebugContext(s.ctx, "IKEv2 MOBIKE candidate ", clientPathRemote(candidate), " failed: ", err)
		if ctx.Err() != nil {
			break
		}
	}
	s.access.Lock()
	superseded := s.mobilityGeneration != generation
	s.access.Unlock()
	if superseded || s.ctx.Err() != nil {
		return
	}
	if lastErr == nil {
		lastErr = E.New("no candidate path")
	}
	s.fail(E.Cause1(errClientMobilityFailed, lastErr))
}

func (s *clientSession) migrationFinished(candidate ikePath, err error) {
	s.access.Lock()
	if s.candidate == nil || !samePath(candidate, s.candidate) {
		s.access.Unlock()
		return
	}
	result := s.candidateResult
	var previous clientPath
	if err == nil {
		previous = s.currentPath
		s.currentPath = s.candidate
	}
	s.candidate = nil
	s.candidateResult = nil
	s.access.Unlock()
	if previous != nil {
		s.closePath(previous)
	}
	result <- err
}
