package cc.coopersoft.keycloak.phone.providers.spi.impl;

import cc.coopersoft.keycloak.phone.Utils;
import cc.coopersoft.keycloak.phone.authentication.requiredactions.ConfigSmsOtpRequiredAction;
import cc.coopersoft.keycloak.phone.authentication.requiredactions.UpdatePhoneNumberRequiredAction;
import cc.coopersoft.keycloak.phone.credential.PhoneOtpCredentialModel;
import cc.coopersoft.keycloak.phone.credential.PhoneOtpCredentialProvider;
import cc.coopersoft.keycloak.phone.credential.PhoneOtpCredentialProviderFactory;
import cc.coopersoft.keycloak.phone.providers.constants.TokenCodeType;
import cc.coopersoft.keycloak.phone.providers.exception.PhoneNumberInvalidException;
import cc.coopersoft.keycloak.phone.providers.jpa.TokenCode;
import cc.coopersoft.keycloak.phone.providers.representations.TokenCodeRepresentation;
import cc.coopersoft.keycloak.phone.providers.spi.PhoneVerificationCodeProvider;
import org.jboss.logging.Logger;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.credential.CredentialModel;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.utils.KeycloakModelUtils;
import java.util.concurrent.atomic.AtomicInteger;
import org.keycloak.models.UserModel;
import org.keycloak.services.validation.Validation;
import org.keycloak.util.JsonSerialization;

import jakarta.persistence.EntityManager;
import jakarta.persistence.NoResultException;
import jakarta.persistence.TemporalType;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.ForbiddenException;
import java.io.IOException;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

public class DefaultPhoneVerificationCodeProvider implements PhoneVerificationCodeProvider {

    private static final Logger logger = Logger.getLogger(DefaultPhoneVerificationCodeProvider.class);

    // Wrong guesses per code; after this many the code is expired and a new one has to be requested
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private final KeycloakSession session;

    DefaultPhoneVerificationCodeProvider(KeycloakSession session) {
        this.session = session;
        if (getRealm() == null) {
            throw new IllegalStateException("The service cannot accept a session without a realm in its context.");
        }
    }

    private EntityManager getEntityManager() {
        return session.getProvider(JpaConnectionProvider.class).getEntityManager();
    }

    private RealmModel getRealm() {
        return session.getContext().getRealm();
    }

    @Override
    public TokenCodeRepresentation ongoingProcess(String phoneNumber, TokenCodeType tokenCodeType) {

        try {
            String resultPhoneNumber = Utils.canonicalizePhoneNumber(session, phoneNumber);
            TokenCode entity = getEntityManager()
                    .createNamedQuery("ongoingProcess", TokenCode.class)
                    .setParameter("realmId", getRealm().getId())
                    .setParameter("phoneNumber", resultPhoneNumber)
                    .setParameter("now", new Date(), TemporalType.TIMESTAMP)
                    .setParameter("type", tokenCodeType.name())
                    .getSingleResult();

            TokenCodeRepresentation tokenCodeRepresentation = new TokenCodeRepresentation();

            tokenCodeRepresentation.setId(entity.getId());
            tokenCodeRepresentation.setPhoneNumber(entity.getPhoneNumber());
            tokenCodeRepresentation.setCode(entity.getCode());
            tokenCodeRepresentation.setType(entity.getType());
            tokenCodeRepresentation.setCreatedAt(entity.getCreatedAt());
            tokenCodeRepresentation.setExpiresAt(entity.getExpiresAt());
            tokenCodeRepresentation.setConfirmed(entity.getConfirmed());

            return tokenCodeRepresentation;
        } catch (NoResultException e) {
            return null;
        } catch (PhoneNumberInvalidException e) {
            logger.warn("Invalid number: " + phoneNumber);
            throw new BadRequestException("Phone number is invalid");
        }
    }

    @Override
    public boolean isAbusing(String phoneNumber, TokenCodeType tokenCodeType,
            String sourceAddr, int sourceHourMaximum, int targetHourMaximum) {

        Date oneHourAgo = new Date(System.currentTimeMillis() - TimeUnit.HOURS.toMillis(1));

        if (targetHourMaximum > 0) {
            long targetCount = (getEntityManager()
                    .createNamedQuery("processesSinceTarget", Long.class)
                    .setParameter("realmId", getRealm().getId())
                    .setParameter("phoneNumber", phoneNumber)
                    .setParameter("date", oneHourAgo, TemporalType.TIMESTAMP)
                    .setParameter("type", tokenCodeType.name())
                    .getSingleResult());
            if (targetCount > targetHourMaximum)
                return true;
        }

        if (sourceHourMaximum > 0) {
            long sourceCount = (getEntityManager()
                    .createNamedQuery("processesSinceSource", Long.class)
                    .setParameter("realmId", getRealm().getId())
                    .setParameter("addr", sourceAddr)
                    .setParameter("date", oneHourAgo, TemporalType.TIMESTAMP)
                    .setParameter("type", tokenCodeType.name())
                    .getSingleResult());
            if (sourceCount > sourceHourMaximum)
                return true;
        }

        return false;
    }

    @Override
    public void persistCode(TokenCodeRepresentation tokenCode, TokenCodeType tokenCodeType, int tokenExpiresIn) {

        TokenCode entity = new TokenCode();
        Instant now = Instant.now();

        entity.setId(tokenCode.getId());
        entity.setRealmId(getRealm().getId());
        entity.setPhoneNumber(tokenCode.getPhoneNumber());
        entity.setCode(tokenCode.getCode());
        entity.setType(tokenCodeType.name());
        entity.setCreatedAt(Date.from(now));
        entity.setExpiresAt(Date.from(now.plusSeconds(tokenExpiresIn)));
        entity.setConfirmed(tokenCode.getConfirmed());
        if (session.getContext().getConnection() != null) {
            entity.setIp(session.getContext().getConnection().getRemoteAddr());
            entity.setPort(session.getContext().getConnection().getRemotePort());
            entity.setHost(session.getContext().getConnection().getRemoteHost());
        }

        getEntityManager().persist(entity);
    }

    @Override
    public void validateCode(UserModel user, String phoneNumber, String code) {
        validateCode(user, phoneNumber, code, TokenCodeType.VERIFY);
    }

    @Override
    public void validateCode(UserModel user, String phoneNumber, String code, TokenCodeType tokenCodeType) {

        // Never log the code itself
        logger.info(String.format("validating %s code for phone %s", tokenCodeType, phoneNumber));

        TokenCodeRepresentation tokenCode = ongoingProcess(phoneNumber, tokenCodeType);
        if (tokenCode == null)
            throw new BadRequestException(String.format("There is no valid ongoing %s process", tokenCodeType.label));

        if (!tokenCode.getCode().equals(code)) {
            if (recordFailedAttempt(tokenCode) >= MAX_FAILED_ATTEMPTS) {
                expireCode(tokenCode.getId());
                logger.warn(String.format("%s code for phone %s expired after %d incorrect attempts", tokenCodeType, phoneNumber, MAX_FAILED_ATTEMPTS));
                throw new ForbiddenException("Too many incorrect codes, request a new one");
            }
            throw new ForbiddenException("Code does not match with expected value");
        }

        logger.info(String.format("User %s correctly answered the %s code", user.getId(), tokenCodeType.label));

        tokenValidated(user, phoneNumber, tokenCode.getId(), TokenCodeType.OTP.equals(tokenCodeType));

        if (TokenCodeType.OTP.equals(tokenCodeType))
            updateUserOTPCredential(user, phoneNumber, tokenCode.getCode());
    }

    /**
     * Counts a wrong guess for this code in the cluster-wide single-use store (shared by all Keycloak nodes).
     * Runs in its own transaction: the request's transaction is rolled back by the ForbiddenException that follows.
     */
    private int recordFailedAttempt(TokenCodeRepresentation tokenCode) {
        String key = "phone-code-failures:" + tokenCode.getId();
        long lifespanSeconds = Math.max(1, (tokenCode.getExpiresAt().getTime() - System.currentTimeMillis()) / 1000);
        String realmId = getRealm().getId();
        AtomicInteger failures = new AtomicInteger();
        KeycloakModelUtils.runJobInTransaction(session.getKeycloakSessionFactory(), s -> {
            s.getContext().setRealm(s.realms().getRealm(realmId));
            SingleUseObjectProvider store = s.singleUseObjects();
            Map<String, String> notes = store.get(key);
            if (notes == null) {
                store.put(key, lifespanSeconds, Map.of("count", "1"));
                failures.set(1);
            } else {
                failures.set(Integer.parseInt(notes.getOrDefault("count", "0")) + 1);
                store.replace(key, Map.of("count", String.valueOf(failures.get())));
            }
        });
        return failures.get();
    }

    /** Expires the code in its own transaction, so it stays expired when the request is rolled back */
    private void expireCode(String tokenCodeId) {
        KeycloakModelUtils.runJobInTransaction(session.getKeycloakSessionFactory(), s -> {
            TokenCode entity = s.getProvider(JpaConnectionProvider.class).getEntityManager().find(TokenCode.class, tokenCodeId);
            if (entity != null) {
                entity.setExpiresAt(new Date());
            }
        });
    }

    @Override
    public void tokenValidated(UserModel user, String phoneNumber, String tokenCodeId, boolean isOTP) {

        boolean updateUserPhoneNumber = !isOTP;
        if (isOTP) {
            updateUserPhoneNumber = PhoneOtpCredentialModel.getSmsOtpCredentialData(user)
                    .map(PhoneOtpCredentialModel.SmsOtpCredentialData::getPhoneNumber)
                    .map(pn -> pn.equals(phoneNumber))
                    .orElse(false);

        }

        if (updateUserPhoneNumber) {
            if (!Utils.isDuplicatePhoneAllowed(session)) {
                session.users()
                        .searchForUserByUserAttributeStream(session.getContext().getRealm(), "phoneNumber", phoneNumber)
                        .filter(u -> !u.getId().equals(user.getId()))
                        .forEach(u -> {
                            logger.info(String.format("User %s also has phone number %s. Un-verifying.", u.getId(),
                                    phoneNumber));
                            u.setSingleAttribute("phoneNumberVerified", "false");

                            u.addRequiredAction(UpdatePhoneNumberRequiredAction.PROVIDER_ID);

                            // remove otp Credentials
                            u.credentialManager()
                                    .getStoredCredentialsByTypeStream(PhoneOtpCredentialModel.TYPE)
                                    .filter(c -> {
                                        try {
                                            PhoneOtpCredentialModel.SmsOtpCredentialData credentialData = JsonSerialization
                                                    .readValue(c.getCredentialData(),
                                                            PhoneOtpCredentialModel.SmsOtpCredentialData.class);
                                            if (Validation.isBlank(credentialData.getPhoneNumber())) {
                                                return true;
                                            }
                                            return credentialData.getPhoneNumber()
                                                    .equals(user.getFirstAttribute("phoneNumber"));
                                        } catch (IOException e) {
                                            logger.warn("Unknown format Otp Credential", e);
                                            return true;
                                        }
                                    })
                                    .map(CredentialModel::getId)
                                    .collect(Collectors.toList())
                                    .forEach(id -> u.credentialManager().removeStoredCredentialById(id));
                        });
            }
            user.setSingleAttribute("phoneNumberVerified", "true");
            user.setSingleAttribute("phoneNumber", phoneNumber);

            user.removeRequiredAction(UpdatePhoneNumberRequiredAction.PROVIDER_ID);
        }

        validateProcess(tokenCodeId, user);

    }

    @Override
    public void validateProcess(String tokenCodeId, UserModel user) {
        TokenCode entity = getEntityManager().find(TokenCode.class, tokenCodeId);
        entity.setConfirmed(true);
        entity.setByWhom(user.getId());
        getEntityManager().persist(entity);
    }

    private void updateUserOTPCredential(UserModel user, String phoneNumber, String code) {
        user.removeRequiredAction(ConfigSmsOtpRequiredAction.PROVIDER_ID);
        PhoneOtpCredentialProvider ocp = (PhoneOtpCredentialProvider) session.getProvider(CredentialProvider.class,
                PhoneOtpCredentialProviderFactory.PROVIDER_ID);
        if (ocp.isConfiguredFor(getRealm(), user, PhoneOtpCredentialModel.TYPE)) {
            var credentialData = new PhoneOtpCredentialModel.SmsOtpCredentialData(phoneNumber,
                    Utils.getOtpExpires(session));
            PhoneOtpCredentialModel.updateOtpCredential(user, credentialData, code);
        }
    }

    @Override
    public void close() {
    }
}
