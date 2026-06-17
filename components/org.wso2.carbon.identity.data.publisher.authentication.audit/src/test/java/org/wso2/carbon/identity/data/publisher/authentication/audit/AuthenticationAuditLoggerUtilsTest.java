/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com) All Rights Reserved.
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.data.publisher.authentication.audit;

import org.mockito.Mock;
import org.testng.Assert;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.authentication.framework.AuthenticatorStatus;
import org.wso2.carbon.identity.application.authentication.framework.config.model.SequenceConfig;
import org.wso2.carbon.identity.application.authentication.framework.context.AuthenticationContext;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedIdPData;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants;
import org.wso2.carbon.identity.data.publisher.authentication.audit.model.AuthenticationAuditData;
import org.wso2.carbon.identity.event.IdentityEventConstants;
import org.wso2.carbon.identity.event.event.Event;

import java.util.HashMap;
import java.util.Map;

import static org.mockito.Mockito.when;
import static org.mockito.MockitoAnnotations.initMocks;

/**
 * Unit tests for {@link AuthenticationAuditLoggerUtils}, covering the tenant-domain resolution for the
 * authentication-success audit event when the LOCAL authenticated-IdP data carries a null user.
 */
public class AuthenticationAuditLoggerUtilsTest {

    private static final String TENANT_DOMAIN = "carbon.super";
    private static final String SUBJECT = "admin";

    @Mock
    private AuthenticationContext mockAuthenticationContext;
    @Mock
    private SequenceConfig mockSequenceConfig;

    @BeforeMethod
    public void setUp() {

        initMocks(this);
        AuthenticatedUser sequenceUser = new AuthenticatedUser();
        sequenceUser.setUserName(SUBJECT);
        sequenceUser.setAuthenticatedSubjectIdentifier(SUBJECT);
        when(mockSequenceConfig.getAuthenticatedUser()).thenReturn(sequenceUser);
        when(mockSequenceConfig.getAuthenticatedIdPs()).thenReturn(FrameworkConstants.LOCAL_IDP_NAME);
        when(mockAuthenticationContext.getSequenceConfig()).thenReturn(mockSequenceConfig);
        // hasPreviousLocalEvent() dereferences the previous-IdP map, so it must never be null.
        when(mockAuthenticationContext.getPreviousAuthenticatedIdPs()).thenReturn(
                new HashMap<String, AuthenticatedIdPData>());
    }

    /**
     * Regression for the SSO-into-session-limit NPE: status PASS with a LOCAL AuthenticatedIdPData whose
     * getUser() is null must not throw and must yield a null tenant domain.
     */
    @Test
    public void testCreateAuthDataObjectWithNullUserInLocalIdpData() {

        AuthenticatedIdPData localIdpData = new AuthenticatedIdPData();
        localIdpData.setIdpName(FrameworkConstants.LOCAL_IDP_NAME);
        localIdpData.setUser(null);
        Map<String, AuthenticatedIdPData> currentAuthenticatedIDPs = new HashMap<>();
        currentAuthenticatedIDPs.put(FrameworkConstants.LOCAL_IDP_NAME, localIdpData);
        when(mockAuthenticationContext.getCurrentAuthenticatedIdPs()).thenReturn(currentAuthenticatedIDPs);

        AuthenticationAuditData auditData = AuthenticationAuditLoggerUtils.createAuthenticationAudiDataObject(
                buildAuthenticationEvent(AuthenticatorStatus.PASS),
                AuthenticationAuditLoggerConstants.AUDIT_AUTHENTICATION);

        Assert.assertNotNull(auditData);
        Assert.assertNull(auditData.getTenantDomain(),
                "Tenant domain must be left null when the LOCAL IdP data has no user.");
        Assert.assertEquals(auditData.getAuthenticatedUser(), SUBJECT);
    }

    /**
     * Normal path: status PASS with a populated LOCAL user resolves the tenant domain unchanged.
     */
    @Test
    public void testCreateAuthDataObjectWithPopulatedLocalUser() {

        AuthenticatedUser localUser = new AuthenticatedUser();
        localUser.setUserName(SUBJECT);
        localUser.setTenantDomain(TENANT_DOMAIN);
        AuthenticatedIdPData localIdpData = new AuthenticatedIdPData();
        localIdpData.setIdpName(FrameworkConstants.LOCAL_IDP_NAME);
        localIdpData.setUser(localUser);
        Map<String, AuthenticatedIdPData> currentAuthenticatedIDPs = new HashMap<>();
        currentAuthenticatedIDPs.put(FrameworkConstants.LOCAL_IDP_NAME, localIdpData);
        when(mockAuthenticationContext.getCurrentAuthenticatedIdPs()).thenReturn(currentAuthenticatedIDPs);

        AuthenticationAuditData auditData = AuthenticationAuditLoggerUtils.createAuthenticationAudiDataObject(
                buildAuthenticationEvent(AuthenticatorStatus.PASS),
                AuthenticationAuditLoggerConstants.AUDIT_AUTHENTICATION);

        Assert.assertNotNull(auditData);
        Assert.assertEquals(auditData.getTenantDomain(), TENANT_DOMAIN);
    }

    /**
     * Edge case: status PASS with no authenticated-IdP data at all leaves the tenant domain null without throwing.
     */
    @Test
    public void testCreateAuthDataObjectWithNoLocalIdpData() {

        when(mockAuthenticationContext.getCurrentAuthenticatedIdPs()).thenReturn(
                new HashMap<String, AuthenticatedIdPData>());

        AuthenticationAuditData auditData = AuthenticationAuditLoggerUtils.createAuthenticationAudiDataObject(
                buildAuthenticationEvent(AuthenticatorStatus.PASS),
                AuthenticationAuditLoggerConstants.AUDIT_AUTHENTICATION);

        Assert.assertNotNull(auditData);
        Assert.assertNull(auditData.getTenantDomain());
    }

    private Event buildAuthenticationEvent(AuthenticatorStatus status) {

        Map<String, Object> params = new HashMap<>();
        params.put(FrameworkConstants.AnalyticsAttributes.USER, new AuthenticatedUser());

        Map<String, Object> eventProperties = new HashMap<>();
        eventProperties.put(IdentityEventConstants.EventProperty.CONTEXT, mockAuthenticationContext);
        eventProperties.put(IdentityEventConstants.EventProperty.PARAMS, params);
        eventProperties.put(IdentityEventConstants.EventProperty.AUTHENTICATION_STATUS, status);
        return new Event(IdentityEventConstants.EventName.AUTHENTICATION_SUCCESS.name(), eventProperties);
    }
}
