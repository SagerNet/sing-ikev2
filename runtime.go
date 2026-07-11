package ikev2

import (
	"math/rand/v2"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	childSADeleteOverlap     = 5 * time.Second
	childSARekeyFallback     = 90 * time.Second
	ikeSADeleteGrace         = 20 * time.Second
	ikeSARekeyFallback       = 90 * time.Second
	followupFailureLimit     = 3
	rekeyGroupRetryLimit     = 5
	defaultDPDInterval       = 120 * time.Second
	defaultChildSoftLimit    = time.Hour
	defaultChildHardLimit    = 2 * time.Hour
	defaultChildJitter       = 6 * time.Minute
	defaultIKESoftLimit      = 2 * time.Hour
	defaultIKEHardLimit      = 4 * time.Hour
	defaultIKEJitter         = 12 * time.Minute
	defaultRetransmitDelay   = 500 * time.Millisecond
	defaultRetransmitStages  = 7
	clientLivenessTimeout    = 20 * time.Second
	displacementProbeTimeout = 3 * time.Second
)

type sessionRuntime struct {
	dpdInterval          time.Duration
	retransmissionDelays []time.Duration
	requestTimeout       time.Duration
	childLifetime        LifetimeOptions
	ikeLifetime          LifetimeOptions
}

func newSessionRuntime(options TimingOptions) (sessionRuntime, error) {
	if options.DPDInterval < 0 {
		return sessionRuntime{}, E.New("negative DPD interval")
	}
	for _, delay := range options.RetransmissionDelays {
		if delay <= 0 {
			return sessionRuntime{}, E.New("non-positive retransmission delay: ", delay)
		}
	}
	runtime := sessionRuntime{
		dpdInterval:          options.DPDInterval,
		retransmissionDelays: options.RetransmissionDelays,
		childLifetime:        options.ChildSALifetime,
		ikeLifetime:          options.IKESALifetime,
	}
	if runtime.dpdInterval == 0 {
		runtime.dpdInterval = defaultDPDInterval
	}
	if len(runtime.retransmissionDelays) == 0 {
		for attempt := range defaultRetransmitStages {
			runtime.retransmissionDelays = append(runtime.retransmissionDelays, defaultRetransmitDelay<<attempt)
		}
	}
	for _, delay := range runtime.retransmissionDelays {
		runtime.requestTimeout += delay
	}
	if runtime.childLifetime == (LifetimeOptions{}) {
		runtime.childLifetime = LifetimeOptions{Soft: defaultChildSoftLimit, Hard: defaultChildHardLimit, MaxJitter: defaultChildJitter}
	}
	if runtime.ikeLifetime == (LifetimeOptions{}) {
		runtime.ikeLifetime = LifetimeOptions{Soft: defaultIKESoftLimit, Hard: defaultIKEHardLimit, MaxJitter: defaultIKEJitter}
	}
	err := validateLifetime(runtime.childLifetime)
	if err != nil {
		return sessionRuntime{}, E.Cause(err, "validate Child SA lifetime")
	}
	err = validateLifetime(runtime.ikeLifetime)
	if err != nil {
		return sessionRuntime{}, E.Cause(err, "validate IKE SA lifetime")
	}
	return runtime, nil
}

func validateLifetime(lifetime LifetimeOptions) error {
	if lifetime.Soft <= 0 || lifetime.Hard <= lifetime.Soft {
		return E.New("soft lifetime must be positive and shorter than the hard lifetime")
	}
	if lifetime.MaxJitter < 0 || lifetime.MaxJitter >= lifetime.Soft {
		return E.New("lifetime jitter must be non-negative and shorter than the soft lifetime")
	}
	return nil
}

func lifetimeDeadlines(lifetime LifetimeOptions, now time.Time) (time.Time, time.Time) {
	soft := lifetime.Soft
	if lifetime.MaxJitter > 0 {
		soft -= rand.N(lifetime.MaxJitter + 1)
	}
	return now.Add(soft), now.Add(lifetime.Hard)
}
