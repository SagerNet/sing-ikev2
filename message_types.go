package ikev2

type payloadType uint8

const (
	payloadTypeNone                     payloadType = 0
	payloadTypeSecurityAssociation      payloadType = 33
	payloadTypeKeyExchange              payloadType = 34
	payloadTypeIdentificationInitiator  payloadType = 35
	payloadTypeIdentificationResponder  payloadType = 36
	payloadTypeCertificate              payloadType = 37
	payloadTypeCertificateRequest       payloadType = 38
	payloadTypeAuthentication           payloadType = 39
	payloadTypeNonce                    payloadType = 40
	payloadTypeNotify                   payloadType = 41
	payloadTypeDelete                   payloadType = 42
	payloadTypeVendorID                 payloadType = 43
	payloadTypeTrafficSelectorInitiator payloadType = 44
	payloadTypeTrafficSelectorResponder payloadType = 45
	payloadTypeEncrypted                payloadType = 46
	payloadTypeConfiguration            payloadType = 47
	payloadTypeExtensibleAuthentication payloadType = 48
	payloadTypeEncryptedFragment        payloadType = 53
)

type exchangeType uint8

const (
	exchangeTypeIKESAInit       exchangeType = 34
	exchangeTypeIKEAuth         exchangeType = 35
	exchangeTypeCreateChildSA   exchangeType = 36
	exchangeTypeInformational   exchangeType = 37
	exchangeTypeIKEIntermediate exchangeType = 43
	exchangeTypeIKEFollowupKE   exchangeType = 44
)

const (
	ikeFlagInitiator uint8 = 0x08
	ikeFlagResponse  uint8 = 0x20
)

type protocolID uint8

const (
	protocolIDNone protocolID = 0
	protocolIDIKE  protocolID = 1
	protocolIDAH   protocolID = 2
	protocolIDESP  protocolID = 3
)

type transformType uint8

const (
	transformTypeEncryption             transformType = 1
	transformTypePseudorandom           transformType = 2
	transformTypeIntegrity              transformType = 3
	transformTypeDiffieHellman          transformType = 4
	transformTypeExtendedSequence       transformType = 5
	transformTypeAdditionalKeyExchange1 transformType = 6
	transformTypeAdditionalKeyExchange7 transformType = 12
)

type transformID uint16

const (
	transformIDEncryptionAESCBC           transformID = 12
	transformIDEncryptionAESCCM8          transformID = 14
	transformIDEncryptionAESCCM12         transformID = 15
	transformIDEncryptionAESCCM16         transformID = 16
	transformIDEncryptionAESGCM8          transformID = 18
	transformIDEncryptionAESGCM12         transformID = 19
	transformIDEncryptionAESGCM16         transformID = 20
	transformIDEncryptionChaCha20Poly1305 transformID = 28
	transformIDPseudorandomHMACSHA1       transformID = 2
	transformIDPseudorandomHMACSHA256     transformID = 5
	transformIDPseudorandomHMACSHA384     transformID = 6
	transformIDPseudorandomHMACSHA512     transformID = 7
	transformIDIntegrityNone              transformID = 0
	transformIDIntegrityHMACSHA196        transformID = 2
	transformIDIntegrityHMACSHA256128     transformID = 12
	transformIDIntegrityHMACSHA384192     transformID = 13
	transformIDIntegrityHMACSHA512256     transformID = 14
	transformIDDiffieHellmanMODP1024      transformID = 2
	transformIDDiffieHellmanMODP2048      transformID = 14
	transformIDDiffieHellmanECP256        transformID = 19
	transformIDDiffieHellmanECP384        transformID = 20
	transformIDDiffieHellmanCurve25519    transformID = 31
	transformIDKeyExchangeNone            transformID = 0
	transformIDKeyExchangeMLKEM768        transformID = 36
	transformIDKeyExchangeMLKEM1024       transformID = 37
	transformIDExtendedSequenceDisabled   transformID = 0
	transformIDDiffieHellmanMODP3072      transformID = 15
	transformIDDiffieHellmanMODP4096      transformID = 16
	transformIDDiffieHellmanECP521        transformID = 21
)

type transformAttributeType uint16

const transformAttributeTypeKeyLength transformAttributeType = 14

type notificationType uint16

const (
	notificationTypeUnsupportedCriticalPayload    notificationType = 1
	notificationTypeInvalidSyntax                 notificationType = 7
	notificationTypeNoProposalChosen              notificationType = 14
	notificationTypeInvalidKEPayload              notificationType = 17
	notificationTypeAuthenticationFailed          notificationType = 24
	notificationTypeNoAdditionalSAs               notificationType = 35
	notificationTypeInternalAddressFailure        notificationType = 36
	notificationTypeFailedCPRequired              notificationType = 37
	notificationTypeTrafficSelectorsUnacceptable  notificationType = 38
	notificationTypeUnacceptableAddresses         notificationType = 40
	notificationTypeTemporaryFailure              notificationType = 43
	notificationTypeChildSANotFound               notificationType = 44
	notificationTypeStateNotFound                 notificationType = 47
	notificationTypeInitialContact                notificationType = 16384
	notificationTypeNATDetectionSourceIP          notificationType = 16388
	notificationTypeNATDetectionDestinationIP     notificationType = 16389
	notificationTypeCookie                        notificationType = 16390
	notificationTypeUseTransportMode              notificationType = 16391
	notificationTypeRekeySA                       notificationType = 16393
	notificationTypeMOBIKESupported               notificationType = 16396
	notificationTypeAdditionalIPv4Address         notificationType = 16397
	notificationTypeAdditionalIPv6Address         notificationType = 16398
	notificationTypeNoAdditionalAddresses         notificationType = 16399
	notificationTypeUpdateSAAddresses             notificationType = 16400
	notificationTypeCookie2                       notificationType = 16401
	notificationTypeNoNATsAllowed                 notificationType = 16402
	notificationTypeIKEv2FragmentationSupported   notificationType = 16430
	notificationTypeSignatureHashAlgorithms       notificationType = 16431
	notificationTypeIntermediateExchangeSupported notificationType = 16438
	notificationTypeAdditionalKeyExchange         notificationType = 16441
)

type identificationType uint8

const (
	identificationTypeIPv4Address identificationType = 1
	identificationTypeFQDN        identificationType = 2
	identificationTypeRFC822      identificationType = 3
	identificationTypeIPv6Address identificationType = 5
	identificationTypeASN1DN      identificationType = 9
	identificationTypeKeyID       identificationType = 11
	identificationTypeNull        identificationType = 13
)

type authenticationMethod uint8

const (
	authenticationMethodRSADigitalSignature     authenticationMethod = 1
	authenticationMethodSharedKey               authenticationMethod = 2
	authenticationMethodECDSASHA256P256         authenticationMethod = 9
	authenticationMethodECDSASHA384P384         authenticationMethod = 10
	authenticationMethodECDSASHA512P521         authenticationMethod = 11
	authenticationMethodGenericDigitalSignature authenticationMethod = 14
)

type certificateEncoding uint8

const (
	certificateEncodingX509Signature certificateEncoding = 4
	certificateEncodingOCSPContent   certificateEncoding = 14
)

type trafficSelectorType uint8

const (
	trafficSelectorTypeIPv4Range trafficSelectorType = 7
	trafficSelectorTypeIPv6Range trafficSelectorType = 8
)

type configurationType uint8

const (
	configurationTypeRequest configurationType = 1
	configurationTypeReply   configurationType = 2
	configurationTypeAck     configurationType = 4
)

type configurationAttributeType uint16

const (
	configurationAttributeTypeInternalIPv4Address   configurationAttributeType = 1
	configurationAttributeTypeInternalIPv4Netmask   configurationAttributeType = 2
	configurationAttributeTypeInternalIPv4DNS       configurationAttributeType = 3
	configurationAttributeTypeInternalIPv4NBNS      configurationAttributeType = 4
	configurationAttributeTypeInternalAddressExpiry configurationAttributeType = 5
	configurationAttributeTypeInternalIPv4DHCP      configurationAttributeType = 6
	configurationAttributeTypeInternalIPv6Address   configurationAttributeType = 8
	configurationAttributeTypeInternalIPv6DNS       configurationAttributeType = 10
	configurationAttributeTypeInternalIPv6DHCP      configurationAttributeType = 12
	configurationAttributeTypeInternalIPv4Subnet    configurationAttributeType = 13
	configurationAttributeTypeSupportedAttributes   configurationAttributeType = 14
	configurationAttributeTypeInternalIPv6Subnet    configurationAttributeType = 15
	configurationAttributeTypeInternalDNSDomain     configurationAttributeType = 25
	configurationAttributeTypeInternalDNSSECTA      configurationAttributeType = 26
)

type ikeHeader struct {
	initiatorSPI uint64
	responderSPI uint64
	nextPayload  payloadType
	exchangeType exchangeType
	flags        uint8
	messageID    uint32
	length       uint32
}

type ikeMessage struct {
	header   ikeHeader
	payloads []payloadBody
	raw      []byte
}

type payloadBody interface {
	payloadType() payloadType
	marshalPayloadBody() []byte
}
