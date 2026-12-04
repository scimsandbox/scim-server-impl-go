package scim

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/scimsandbox/scim-server-impl-go/internal/model"
)

func newTestUser() *model.ScimUser {
	return &model.ScimUser{
		ID:           uuid.New(),
		UserName:     "testUser",
		CreatedAt:    time.Now(),
		LastModified: time.Now(),
	}
}

func TestApplyPatchOperations_Empty(t *testing.T) {
	u := newTestUser()
	if err := ApplyPatchOperations(u, nil); err == nil {
		t.Fatalf("expected error for nil operations")
	}
	if err := ApplyPatchOperations(u, []map[string]any{}); err == nil {
		t.Fatalf("expected error for empty operations")
	}
}

func TestApplyPatchOperations_ReadOnlyAttributes(t *testing.T) {
	u := newTestUser()
	readOnly := []string{"id", "meta", "meta.created", "meta.lastModified", "meta.location", "meta.resourceType", "meta.version", "groups"}
	for _, attr := range readOnly {
		ops := []map[string]any{{"op": "replace", "path": attr, "value": "newId"}}
		if err := ApplyPatchOperations(u, ops); err == nil {
			t.Fatalf("expected error for read-only attribute %s", attr)
		}
	}
}

func TestApplyPatchOperations_UnknownOperation(t *testing.T) {
	u := newTestUser()
	ops := []map[string]any{{"op": "unknown", "path": "userName", "value": "newId"}}
	if err := ApplyPatchOperations(u, ops); err == nil {
		t.Fatalf("expected error for unknown operation")
	}
}

func TestApplyPatchOperations_AddNoPath(t *testing.T) {
	u := newTestUser()
	ops := []map[string]any{{"op": "add", "value": map[string]any{"userName": "newValue", "nickName": "newNick"}}}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if u.UserName != "newValue" {
		t.Fatalf("expected username updated, got %s", u.UserName)
	}
	if u.NickName == nil || *u.NickName != "newNick" {
		t.Fatalf("expected nickName updated")
	}

	// Invalid Add no path (not a map)
	opsInvalid := []map[string]any{{"op": "add", "value": "string"}}
	if err := ApplyPatchOperations(u, opsInvalid); err == nil {
		t.Fatalf("expected error for non-map value with no path")
	}
}

func TestApplyPatchOperations_AddSingleAttributes(t *testing.T) {
	u := newTestUser()
	ops := []map[string]any{
		{"op": "add", "path": "externalId", "value": "ext123"},
		{"op": "add", "path": "displayName", "value": "Display Name"},
		{"op": "add", "path": "nickName", "value": "Nick"},
		{"op": "add", "path": "profileUrl", "value": "http://example.com"},
		{"op": "add", "path": "title", "value": "Title"},
		{"op": "add", "path": "userType", "value": "Employee"},
		{"op": "add", "path": "preferredLanguage", "value": "en"},
		{"op": "add", "path": "locale", "value": "en-US"},
		{"op": "add", "path": "timezone", "value": "UTC"},
		{"op": "add", "path": "active", "value": true},
		{"op": "add", "path": "password", "value": "newsecret123"},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	assertStringPtrEquals(t, "externalId", u.ExternalID, "ext123")
	assertStringPtrEquals(t, "displayName", u.DisplayName, "Display Name")
	assertStringPtrEquals(t, "nickName", u.NickName, "Nick")
	assertStringPtrEquals(t, "profileUrl", u.ProfileUrl, "http://example.com")
	assertStringPtrEquals(t, "title", u.Title, "Title")
	assertStringPtrEquals(t, "userType", u.UserType, "Employee")
	assertStringPtrEquals(t, "preferredLanguage", u.PreferredLanguage, "en")
	assertStringPtrEquals(t, "locale", u.Locale, "en-US")
	assertStringPtrEquals(t, "timezone", u.Timezone, "UTC")
	if !u.Active {
		t.Fatalf("active expected true")
	}
	if u.Password == nil {
		t.Fatalf("expected password to be set")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(*u.Password), []byte("newsecret123")); err != nil {
		t.Fatalf("bcrypt comparison failed: %v", err)
	}
}

func TestApplyPatchOperations_AddSubAttributes(t *testing.T) {
	u := newTestUser()
	ops := []map[string]any{
		{"op": "add", "path": "name.formatted", "value": "Formatted"},
		{"op": "add", "path": "name.familyName", "value": "Family"},
		{"op": "add", "path": "name.givenName", "value": "Given"},
		{"op": "add", "path": "name.middleName", "value": "Middle"},
		{"op": "add", "path": "name.honorificPrefix", "value": "Prefix"},
		{"op": "add", "path": "name.honorificSuffix", "value": "Suffix"},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	assertStringPtrEquals(t, "nameFormatted", u.NameFormatted, "Formatted")
	assertStringPtrEquals(t, "nameFamilyName", u.NameFamilyName, "Family")
	assertStringPtrEquals(t, "nameGivenName", u.NameGivenName, "Given")
	assertStringPtrEquals(t, "nameMiddleName", u.NameMiddleName, "Middle")
	assertStringPtrEquals(t, "nameHonorificPrefix", u.NameHonorificPrefix, "Prefix")
	assertStringPtrEquals(t, "nameHonorificSuffix", u.NameHonorificSuffix, "Suffix")

	// Unknown name sub-attribute
	opsErr := []map[string]any{{"op": "add", "path": "name.unknown", "value": "Val"}}
	if err := ApplyPatchOperations(u, opsErr); err == nil {
		t.Fatalf("expected error for unknown name sub-attribute")
	}

	// Unknown parent attribute
	opsErr2 := []map[string]any{{"op": "add", "path": "unknown.sub", "value": "Val"}}
	if err := ApplyPatchOperations(u, opsErr2); err == nil {
		t.Fatalf("expected error for unknown parent attribute")
	}
}

func TestApplyPatchOperations_AddEnterpriseAttributes(t *testing.T) {
	u := newTestUser()
	prefix := "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:"
	ops := []map[string]any{
		{"op": "add", "path": prefix + "employeeNumber", "value": "12345"},
		{"op": "add", "path": prefix + "costCenter", "value": "CC1"},
		{"op": "add", "path": prefix + "organization", "value": "Org"},
		{"op": "add", "path": prefix + "division", "value": "Div"},
		{"op": "add", "path": prefix + "department", "value": "Dept"},
		{"op": "add", "path": prefix + "manager", "value": "bob"},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	assertStringPtrEquals(t, "employeeNumber", u.EnterpriseEmployeeNumber, "12345")
	assertStringPtrEquals(t, "costCenter", u.EnterpriseCostCenter, "CC1")
	assertStringPtrEquals(t, "organization", u.EnterpriseOrganization, "Org")
	assertStringPtrEquals(t, "division", u.EnterpriseDivision, "Div")
	assertStringPtrEquals(t, "department", u.EnterpriseDepartment, "Dept")
	assertStringPtrEquals(t, "managerValue", u.EnterpriseManagerValue, "bob")

	// Manager as complex object
	mgrObj := map[string]any{"value": "alice", "$ref": "http://example.com/Users/alice", "displayName": "Alice"}
	opsObjMgr := []map[string]any{{"op": "add", "path": prefix + "manager", "value": mgrObj}}
	if err := ApplyPatchOperations(u, opsObjMgr); err != nil {
		t.Fatalf("apply manager object failed: %v", err)
	}
	assertStringPtrEquals(t, "managerValue", u.EnterpriseManagerValue, "alice")
	assertStringPtrEquals(t, "managerRef", u.EnterpriseManagerRef, "http://example.com/Users/alice")
	// RFC 7643 §4.3: manager.displayName is readOnly and must not be populated from client input
	if u.EnterpriseManagerDisplay != nil {
		t.Fatalf("expected EnterpriseManagerDisplay to remain nil on client input (readOnly), got %q", *u.EnterpriseManagerDisplay)
	}

	// Unknown enterprise attribute
	opsErr := []map[string]any{{"op": "add", "path": prefix + "unknown", "value": "Val"}}
	if err := ApplyPatchOperations(u, opsErr); err == nil {
		t.Fatalf("expected error for unknown enterprise attribute")
	}
}

func TestApplyPatchOperations_AddMultiValuedAttributes(t *testing.T) {
	u := newTestUser()
	ops := []map[string]any{
		{"op": "add", "path": "emails", "value": []any{map[string]any{"value": "bob@example.com", "type": "work", "primary": true}}},
		{"op": "add", "path": "phoneNumbers", "value": map[string]any{"value": "123-456", "type": "work"}},
		{"op": "add", "path": "addresses", "value": []any{map[string]any{"type": "work", "streetAddress": "123 Main St", "postalCode": "12345", "region": "NY", "country": "USA"}}},
		{"op": "add", "path": "ims", "value": []any{map[string]any{"value": "bob_aim", "type": "aim"}}},
		{"op": "add", "path": "photos", "value": []any{map[string]any{"value": "http://example.com/photo.jpg", "type": "photo"}}},
		{"op": "add", "path": "roles", "value": []any{map[string]any{"value": "Admin"}}},
		{"op": "add", "path": "entitlements", "value": []any{map[string]any{"value": "Premium"}}},
		{"op": "add", "path": "x509Certificates", "value": []any{map[string]any{"value": "dGVzdA=="}}},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if len(u.Emails) != 1 || u.Emails[0].Value != "bob@example.com" {
		t.Fatalf("emails not added correctly")
	}
	if len(u.PhoneNumbers) != 1 || u.PhoneNumbers[0].Value != "123-456" {
		t.Fatalf("phoneNumbers not added correctly")
	}
	if len(u.Addresses) != 1 || u.Addresses[0].StreetAddress != "123 Main St" {
		t.Fatalf("addresses not added correctly")
	}
	if len(u.Ims) != 1 || u.Ims[0].Value != "bob_aim" {
		t.Fatalf("ims not added correctly")
	}
	if len(u.Photos) != 1 {
		t.Fatalf("photos not added correctly")
	}
	if len(u.Roles) != 1 || u.Roles[0].Value != "Admin" {
		t.Fatalf("roles not added correctly")
	}
	if len(u.Entitlements) != 1 || u.Entitlements[0].Value != "Premium" {
		t.Fatalf("entitlements not added correctly")
	}
	if len(u.X509Certificates) != 1 || u.X509Certificates[0].Value != "dGVzdA==" {
		t.Fatalf("x509Certificates not added correctly")
	}

	// Invalid: multi-valued with non-list/map value
	opsErr := []map[string]any{{"op": "add", "path": "emails", "value": "NotAListOrMap"}}
	if err := ApplyPatchOperations(u, opsErr); err == nil {
		t.Fatalf("expected error for non-list/map multi-valued value")
	}

	// Unknown collection
	opsErr2 := []map[string]any{{"op": "add", "path": "unknownCollection", "value": "val"}}
	if err := ApplyPatchOperations(u, opsErr2); err == nil {
		t.Fatalf("expected error for unknown collection")
	}
}

func TestApplyPatchOperations_ReplaceNoPath(t *testing.T) {
	u := newTestUser()
	ops := []map[string]any{{"op": "replace", "value": map[string]any{"userName": "newValue", "nickName": "newNick"}}}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if u.UserName != "newValue" {
		t.Fatalf("expected userName newValue, got %s", u.UserName)
	}

	// Invalid: non-map value
	opsInvalid := []map[string]any{{"op": "replace", "value": "string"}}
	if err := ApplyPatchOperations(u, opsInvalid); err == nil {
		t.Fatalf("expected error for non-map replace with no path")
	}
}

func TestApplyPatchOperations_ReplaceMultiValuedAttributes(t *testing.T) {
	u := newTestUser()
	u.Emails = append(u.Emails, model.ScimUserEmail{Value: "old@example.com", Type: "work"})

	ops := []map[string]any{
		{"op": "replace", "path": "emails", "value": []any{map[string]any{"value": "new@example.com", "type": "work"}}},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if len(u.Emails) != 1 || u.Emails[0].Value != "new@example.com" {
		t.Fatalf("emails not replaced correctly")
	}
}

func TestApplyPatchOperations_RemoveAttributes(t *testing.T) {
	u := newTestUser()
	ext := "ext123"
	disp := "Display"
	nick := "nick"
	prof := "url"
	title := "Title"
	utype := "dev"
	lang := "en"
	loc := "US"
	tz := "UTC"
	fmt := "Formatted"
	cc := "CC1"

	u.ExternalID = &ext
	u.DisplayName = &disp
	u.NickName = &nick
	u.ProfileUrl = &prof
	u.Title = &title
	u.UserType = &utype
	u.PreferredLanguage = &lang
	u.Locale = &loc
	u.Timezone = &tz
	u.NameFormatted = &fmt
	u.EnterpriseCostCenter = &cc
	u.Emails = append(u.Emails, model.ScimUserEmail{})
	u.PhoneNumbers = append(u.PhoneNumbers, model.ScimUserPhoneNumber{})
	u.Addresses = append(u.Addresses, model.ScimUserAddress{})
	u.Ims = append(u.Ims, model.ScimUserIm{})
	u.Photos = append(u.Photos, model.ScimUserPhoto{})
	u.Entitlements = append(u.Entitlements, model.ScimUserEntitlement{})
	u.Roles = append(u.Roles, model.ScimUserRole{})
	u.X509Certificates = append(u.X509Certificates, model.ScimUserX509Certificate{})

	ops := []map[string]any{
		{"op": "remove", "path": "externalId"},
		{"op": "remove", "path": "displayName"},
		{"op": "remove", "path": "nickName"},
		{"op": "remove", "path": "profileUrl"},
		{"op": "remove", "path": "title"},
		{"op": "remove", "path": "userType"},
		{"op": "remove", "path": "preferredLanguage"},
		{"op": "remove", "path": "locale"},
		{"op": "remove", "path": "timezone"},
		{"op": "remove", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:costCenter"},
		{"op": "remove", "path": "emails"},
		{"op": "remove", "path": "phoneNumbers"},
		{"op": "remove", "path": "addresses"},
		{"op": "remove", "path": "ims"},
		{"op": "remove", "path": "photos"},
		{"op": "remove", "path": "entitlements"},
		{"op": "remove", "path": "roles"},
		{"op": "remove", "path": "x509Certificates"},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}

	if u.ExternalID != nil {
		t.Fatalf("externalId not cleared")
	}
	if u.DisplayName != nil {
		t.Fatalf("displayName not cleared")
	}
	if u.NickName != nil {
		t.Fatalf("nickName not cleared")
	}
	if u.EnterpriseCostCenter != nil {
		t.Fatalf("costCenter not cleared")
	}
	if u.Emails != nil {
		t.Fatalf("emails not cleared")
	}
	if u.PhoneNumbers != nil {
		t.Fatalf("phoneNumbers not cleared")
	}

	// Unknown attribute
	opsErr := []map[string]any{{"op": "remove", "path": "unknownAttr"}}
	if err := ApplyPatchOperations(u, opsErr); err == nil {
		t.Fatalf("expected error for unknown attribute")
	}

	// Remove without path
	opsErrNoPath := []map[string]any{{"op": "remove"}}
	if err := ApplyPatchOperations(u, opsErrNoPath); err == nil {
		t.Fatalf("expected error for remove without path")
	}
}

func TestApplyPatchOperations_FilteredReplace(t *testing.T) {
	u := newTestUser()
	u.Emails = append(u.Emails, model.ScimUserEmail{Value: "work@example.com", Type: "work"})
	u.Emails = append(u.Emails, model.ScimUserEmail{Value: "home@example.com", Type: "home"})

	ops := []map[string]any{{"op": "replace", "path": `emails[type eq "work"].value`, "value": "new_work@example.com"}}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if u.Emails[0].Value != "new_work@example.com" {
		t.Fatalf("filtered replace didn't update")
	}
	if u.Emails[1].Value != "home@example.com" {
		t.Fatalf("other email modified")
	}
}

func TestApplyPatchOperations_FilteredRemoveAllTypes(t *testing.T) {
	u := newTestUser()
	u.Emails = append(u.Emails, model.ScimUserEmail{Value: "work@example.com", Type: "work"})
	u.Emails = append(u.Emails, model.ScimUserEmail{Value: "home@example.com", Type: "home"})
	u.PhoneNumbers = append(u.PhoneNumbers, model.ScimUserPhoneNumber{Type: "work"})
	u.Addresses = append(u.Addresses, model.ScimUserAddress{Type: "work"})
	u.Roles = append(u.Roles, model.ScimUserRole{Value: "Admin"})
	u.Entitlements = append(u.Entitlements, model.ScimUserEntitlement{Value: "Prem"})
	u.Ims = append(u.Ims, model.ScimUserIm{Type: "aim"})
	u.Photos = append(u.Photos, model.ScimUserPhoto{Type: "photo"})
	u.X509Certificates = append(u.X509Certificates, model.ScimUserX509Certificate{Value: "abc"})

	ops := []map[string]any{
		{"op": "remove", "path": `emails[type eq "work"]`},
		{"op": "remove", "path": `phoneNumbers[type eq "work"]`},
		{"op": "remove", "path": `addresses[type eq "work"]`},
		{"op": "remove", "path": `roles[value eq "Admin"]`},
		{"op": "remove", "path": `entitlements[value eq "Prem"]`},
		{"op": "remove", "path": `ims[type eq "aim"]`},
		{"op": "remove", "path": `photos[type eq "photo"]`},
		{"op": "remove", "path": `x509Certificates[value eq "abc"]`},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}

	if len(u.Emails) != 1 || u.Emails[0].Value != "home@example.com" {
		t.Fatalf("email filtered remove incorrect")
	}
	if len(u.PhoneNumbers) != 0 {
		t.Fatalf("phoneNumbers not cleared")
	}
	if len(u.Addresses) != 0 {
		t.Fatalf("addresses not cleared")
	}
	if len(u.Roles) != 0 {
		t.Fatalf("roles not cleared")
	}
	if len(u.Entitlements) != 0 {
		t.Fatalf("entitlements not cleared")
	}
	if len(u.Ims) != 0 {
		t.Fatalf("ims not cleared")
	}
	if len(u.Photos) != 0 {
		t.Fatalf("photos not cleared")
	}
	if len(u.X509Certificates) != 0 {
		t.Fatalf("x509Certificates not cleared")
	}

	// Unknown collection
	opsErr := []map[string]any{{"op": "remove", "path": `unknown[type eq "work"]`}}
	if err := ApplyPatchOperations(u, opsErr); err == nil {
		t.Fatalf("expected error for unknown filtered collection")
	}
}

func TestApplyPatchOperations_FilteredReplaceSubAttributes(t *testing.T) {
	u := newTestUser()
	u.Emails = append(u.Emails, model.ScimUserEmail{Type: "work"})
	u.PhoneNumbers = append(u.PhoneNumbers, model.ScimUserPhoneNumber{Type: "work"})
	u.Addresses = append(u.Addresses, model.ScimUserAddress{Type: "work"})
	u.Ims = append(u.Ims, model.ScimUserIm{Type: "aim"})
	u.Photos = append(u.Photos, model.ScimUserPhoto{Type: "photo"})
	u.Roles = append(u.Roles, model.ScimUserRole{Value: "Admin"})
	u.Entitlements = append(u.Entitlements, model.ScimUserEntitlement{Value: "Prem"})
	u.X509Certificates = append(u.X509Certificates, model.ScimUserX509Certificate{Value: "abc"})

	ops := []map[string]any{
		{"op": "replace", "path": `emails[type eq "work"].display`, "value": "Work Email"},
		{"op": "replace", "path": `phoneNumbers[type eq "work"].primary`, "value": true},
		{"op": "replace", "path": `phoneNumbers[type eq "work"].display`, "value": "Disp"},
		{"op": "replace", "path": `addresses[type eq "work"].locality`, "value": "City"},
		{"op": "replace", "path": `addresses[type eq "work"].primary`, "value": true},
		{"op": "replace", "path": `addresses[type eq "work"].formatted`, "value": "Formatted"},
		{"op": "replace", "path": `ims[type eq "aim"].value`, "value": "bob_aim2"},
		{"op": "replace", "path": `ims[type eq "aim"].primary`, "value": true},
		{"op": "replace", "path": `ims[type eq "aim"].display`, "value": "disp"},
		{"op": "replace", "path": `photos[type eq "photo"].primary`, "value": true},
		{"op": "replace", "path": `photos[type eq "photo"].display`, "value": "disp"},
		{"op": "replace", "path": `roles[value eq "Admin"].display`, "value": "Administrator"},
		{"op": "replace", "path": `roles[value eq "Admin"].primary`, "value": true},
		{"op": "replace", "path": `entitlements[value eq "Prem"].type`, "value": "type2"},
		{"op": "replace", "path": `entitlements[value eq "Prem"].primary`, "value": true},
		{"op": "replace", "path": `entitlements[value eq "Prem"].display`, "value": "Disp"},
		{"op": "replace", "path": `x509Certificates[value eq "abc"].display`, "value": "certDisplay"},
		{"op": "replace", "path": `x509Certificates[value eq "abc"].primary`, "value": true},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}

	if u.Emails[0].Display != "Work Email" {
		t.Fatalf("email display not set")
	}
	if !u.PhoneNumbers[0].PrimaryFlag {
		t.Fatalf("phone primary not set")
	}
	if u.Addresses[0].Locality != "City" {
		t.Fatalf("address locality not set")
	}
	if u.Ims[0].Value != "bob_aim2" {
		t.Fatalf("im value not set")
	}
	if !u.Photos[0].PrimaryFlag {
		t.Fatalf("photo primary not set")
	}
	if u.Roles[0].Display != "Administrator" {
		t.Fatalf("role display not set")
	}
	if u.Entitlements[0].Type != "type2" {
		t.Fatalf("entitlement type not set")
	}
	if u.X509Certificates[0].Display != "certDisplay" {
		t.Fatalf("cert display not set")
	}
}

func TestApplyPatchOperations_FilteredMatchNotFound(t *testing.T) {
	u := newTestUser()
	// No emails => filter should not find match
	ops := []map[string]any{
		{"op": "replace", "path": `emails[type eq "work"].value`, "value": "new"},
	}
	if err := ApplyPatchOperations(u, ops); err == nil {
		t.Fatalf("expected error for no matching item")
	}
}

func TestApplyPatchOperations_FilteredInvalidSyntax(t *testing.T) {
	u := newTestUser()
	u.Emails = append(u.Emails, model.ScimUserEmail{Type: "work"})

	// Filter without space before value
	ops := []map[string]any{
		{"op": "replace", "path": `emails[type eq"work"].value`, "value": "new"},
	}
	if err := ApplyPatchOperations(u, ops); err == nil {
		t.Fatalf("expected error for invalid filter syntax")
	}
}

func TestApplyPatchOperations_ReplaceNameNoPath_RFC7644(t *testing.T) {
	u := newTestUser()
	ops := []map[string]any{
		{
			"op": "replace",
			"value": map[string]any{
				"name": map[string]any{
					"familyName": "Jensen",
					"givenName":  "Barbara",
				},
			},
		},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	assertStringPtrEquals(t, "nameFamilyName", u.NameFamilyName, "Jensen")
	assertStringPtrEquals(t, "nameGivenName", u.NameGivenName, "Barbara")
}

func TestApplyPatchOperations_UserReportedScenario(t *testing.T) {
	u := newTestUser()
	dispOld := "Vinko-Wigbert Roht-Rogner"
	famOld := "Adams"
	givOld := "Jans"
	u.DisplayName = &dispOld
	u.NameFamilyName = &famOld
	u.NameGivenName = &givOld

	ops := []map[string]any{
		{
			"op": "replace",
			"value": map[string]any{
				"displayName": "Vinko-Wigbert Roht-Rogner TEST CHANGE",
			},
		},
		{
			"op": "replace",
			"value": map[string]any{
				"name": map[string]any{
					"familyName": "Roht-Rogner TEST CHANGE",
					"formatted":  "Karan Roht-Rogner TEST CHANGE",
				},
			},
		},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	assertStringPtrEquals(t, "displayName", u.DisplayName, "Vinko-Wigbert Roht-Rogner TEST CHANGE")
	assertStringPtrEquals(t, "nameFamilyName", u.NameFamilyName, "Roht-Rogner TEST CHANGE")
	assertStringPtrEquals(t, "nameFormatted", u.NameFormatted, "Karan Roht-Rogner TEST CHANGE")
	// Verify unspecified sub-attribute (givenName) is preserved per RFC 7644 Section 3.5.2.1
	assertStringPtrEquals(t, "nameGivenName", u.NameGivenName, "Jans")
}

func TestApplyPatchOperations_NameWithPath(t *testing.T) {
	u := newTestUser()
	// Bare path "name"
	ops := []map[string]any{
		{
			"op":   "replace",
			"path": "name",
			"value": map[string]any{
				"familyName": "Doe",
				"givenName":  "John",
			},
		},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply bare path name failed: %v", err)
	}
	assertStringPtrEquals(t, "nameFamilyName", u.NameFamilyName, "Doe")
	assertStringPtrEquals(t, "nameGivenName", u.NameGivenName, "John")

	// URN-prefixed path
	opsURN := []map[string]any{
		{
			"op":   "replace",
			"path": "urn:ietf:params:scim:schemas:core:2.0:User:name",
			"value": map[string]any{
				"familyName": "Smith",
			},
		},
	}
	if err := ApplyPatchOperations(u, opsURN); err != nil {
		t.Fatalf("apply urn path name failed: %v", err)
	}
	assertStringPtrEquals(t, "nameFamilyName", u.NameFamilyName, "Smith")
	assertStringPtrEquals(t, "nameGivenName", u.NameGivenName, "John")
}

func TestApplyPatchOperations_RemoveName(t *testing.T) {
	u := newTestUser()
	f := "Family"
	g := "Given"
	fmt := "Formatted"
	u.NameFamilyName = &f
	u.NameGivenName = &g
	u.NameFormatted = &fmt

	ops := []map[string]any{
		{"op": "remove", "path": "name"},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply remove name failed: %v", err)
	}
	if u.NameFamilyName != nil || u.NameGivenName != nil || u.NameFormatted != nil {
		t.Fatalf("expected all name fields to be nil after remove name")
	}
}

func TestApplyPatchOperations_ReplaceNameNull(t *testing.T) {
	u := newTestUser()
	f := "Family"
	u.NameFamilyName = &f

	ops := []map[string]any{
		{
			"op": "replace",
			"value": map[string]any{
				"name": nil,
			},
		},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply replace name null failed: %v", err)
	}
	if u.NameFamilyName != nil {
		t.Fatalf("expected nameFamilyName to be nil after setting name to null")
	}
}

func TestApplyPatchOperations_InvalidNameValue(t *testing.T) {
	u := newTestUser()
	// Non-map value for name
	ops := []map[string]any{
		{
			"op": "replace",
			"value": map[string]any{
				"name": "not-an-object",
			},
		},
	}
	if err := ApplyPatchOperations(u, ops); err == nil {
		t.Fatalf("expected error for non-map name value")
	}

	// Unknown sub-attribute
	opsUnknown := []map[string]any{
		{
			"op": "replace",
			"value": map[string]any{
				"name": map[string]any{
					"unknownField": "bad",
				},
			},
		},
	}
	if err := ApplyPatchOperations(u, opsUnknown); err == nil {
		t.Fatalf("expected error for unknown name sub-attribute")
	}
}

func TestApplyPatchOperations_ReplaceNoPath_MultiValuedReplaces(t *testing.T) {
	u := newTestUser()
	u.Emails = append(u.Emails, model.ScimUserEmail{Value: "old@example.com", Type: "work"})

	ops := []map[string]any{
		{
			"op": "replace",
			"value": map[string]any{
				"emails": []any{
					map[string]any{"value": "new@example.com", "type": "work"},
				},
			},
		},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if len(u.Emails) != 1 || u.Emails[0].Value != "new@example.com" {
		t.Fatalf("expected 1 replaced email, got %v", u.Emails)
	}
}

func TestApplyPatchOperations_ReplaceNoPath_EnterpriseExtension(t *testing.T) {
	u := newTestUser()
	ops := []map[string]any{
		{
			"op": "replace",
			"value": map[string]any{
				"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber": "EMP-999",
				"costCenter": "CC-GLOBAL",
			},
		},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply enterprise replace failed: %v", err)
	}
	assertStringPtrEquals(t, "employeeNumber", u.EnterpriseEmployeeNumber, "EMP-999")
	assertStringPtrEquals(t, "costCenter", u.EnterpriseCostCenter, "CC-GLOBAL")
}

func TestApplyPatchOperations_ReplaceMultiValued_NullOrEmpty(t *testing.T) {
	u := newTestUser()
	u.Emails = append(u.Emails, model.ScimUserEmail{Value: "old@example.com", Type: "work"})

	// Replace with empty array
	opsEmpty := []map[string]any{
		{"op": "replace", "path": "emails", "value": []any{}},
	}
	if err := ApplyPatchOperations(u, opsEmpty); err != nil {
		t.Fatalf("apply empty array failed: %v", err)
	}
	if len(u.Emails) != 0 {
		t.Fatalf("expected 0 emails, got %d", len(u.Emails))
	}

	// Replace with nil
	u.Emails = append(u.Emails, model.ScimUserEmail{Value: "old@example.com", Type: "work"})
	opsNil := []map[string]any{
		{"op": "replace", "value": map[string]any{"emails": nil}},
	}
	if err := ApplyPatchOperations(u, opsNil); err != nil {
		t.Fatalf("apply nil failed: %v", err)
	}
	if len(u.Emails) != 0 {
		t.Fatalf("expected 0 emails after nil replace, got %d", len(u.Emails))
	}
}

func TestApplyPatchOperations_ReplaceNoPath_RFC7644_Page46Example(t *testing.T) {
	u := newTestUser()
	u.NickName = toStringPtr("OldNick")
	u.Emails = append(u.Emails, model.ScimUserEmail{Value: "old@example.com", Type: "work"})

	ops := []map[string]any{
		{
			"op": "replace",
			"value": map[string]any{
				"emails": []any{
					map[string]any{"value": "bjensen@example.com", "type": "work", "primary": true},
					map[string]any{"value": "babs@jensen.org", "type": "home"},
				},
				"nickname": "Babs",
			},
		},
	}
	if err := ApplyPatchOperations(u, ops); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	assertStringPtrEquals(t, "nickname", u.NickName, "Babs")
	if len(u.Emails) != 2 {
		t.Fatalf("expected 2 emails, got %d", len(u.Emails))
	}
	if u.Emails[0].Value != "bjensen@example.com" || u.Emails[1].Value != "babs@jensen.org" {
		t.Fatalf("emails mismatch: %v", u.Emails)
	}
}

func assertStringPtrEquals(t *testing.T, name string, ptr *string, want string) {
	t.Helper()
	if ptr == nil {
		t.Fatalf("%s is nil, expected %q", name, want)
	}
	if *ptr != want {
		t.Fatalf("%s = %q, want %q", name, *ptr, want)
	}
}

func TestApplyPatchOperations_AddMissingValue_PAT24(t *testing.T) {
	tests := []struct {
		name string
		op   map[string]any
	}{
		{
			name: "missing value key with path",
			op: map[string]any{
				"op":   "add",
				"path": "title",
			},
		},
		{
			name: "explicit nil value with path",
			op: map[string]any{
				"op":    "add",
				"path":  "title",
				"value": nil,
			},
		},
		{
			name: "missing value key without path",
			op: map[string]any{
				"op": "add",
			},
		},
		{
			name: "explicit nil value without path",
			op: map[string]any{
				"op":    "add",
				"value": nil,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := newTestUser()
			err := ApplyPatchOperations(u, []map[string]any{tc.op})
			if err == nil {
				t.Fatalf("expected error for PATCH add missing value member (RFC 7644 §3.5.2.1)")
			}
			scimErr, ok := err.(*ScimError)
			if !ok {
				t.Fatalf("expected *ScimError, got %T: %v", err, err)
			}
			if scimErr.Status != 400 {
				t.Errorf("status = %d, want 400", scimErr.Status)
			}
			if scimErr.ScimType != "invalidValue" {
				t.Errorf("scimType = %q, want invalidValue", scimErr.ScimType)
			}
		})
	}
}

func TestApplyPatchOperations_PrimaryFlagDemotion_PAT27(t *testing.T) {
	t.Run("filtered replace .primary sets new primary and demotes existing primary across all collections", func(t *testing.T) {
		u := newTestUser()
		u.Emails = []model.ScimUserEmail{
			{Value: "work@example.com", Type: "work", PrimaryFlag: true},
			{Value: "home@example.com", Type: "home", PrimaryFlag: false},
		}
		u.PhoneNumbers = []model.ScimUserPhoneNumber{
			{Value: "111", Type: "work", PrimaryFlag: true},
			{Value: "222", Type: "home", PrimaryFlag: false},
		}
		u.Addresses = []model.ScimUserAddress{
			{StreetAddress: "1 Work Way", Type: "work", PrimaryFlag: true},
			{StreetAddress: "2 Home Ln", Type: "home", PrimaryFlag: false},
		}
		u.Ims = []model.ScimUserIm{
			{Value: "im1", Type: "aim", PrimaryFlag: true},
			{Value: "im2", Type: "xmpp", PrimaryFlag: false},
		}
		u.Photos = []model.ScimUserPhoto{
			{Value: "https://example.com/1.png", Type: "photo", PrimaryFlag: true},
			{Value: "https://example.com/2.png", Type: "thumbnail", PrimaryFlag: false},
		}
		u.Entitlements = []model.ScimUserEntitlement{
			{Value: "ent1", Type: "t1", PrimaryFlag: true},
			{Value: "ent2", Type: "t2", PrimaryFlag: false},
		}
		u.Roles = []model.ScimUserRole{
			{Value: "role1", Type: "t1", PrimaryFlag: true},
			{Value: "role2", Type: "t2", PrimaryFlag: false},
		}
		u.X509Certificates = []model.ScimUserX509Certificate{
			{Value: "Y2VydDE=", Type: "t1", PrimaryFlag: true},
			{Value: "Y2VydDI=", Type: "t2", PrimaryFlag: false},
		}

		ops := []map[string]any{
			{"op": "replace", "path": `emails[type eq "home"].primary`, "value": true},
			{"op": "replace", "path": `phoneNumbers[type eq "home"].primary`, "value": true},
			{"op": "replace", "path": `addresses[type eq "home"].primary`, "value": true},
			{"op": "replace", "path": `ims[type eq "xmpp"].primary`, "value": true},
			{"op": "replace", "path": `photos[type eq "thumbnail"].primary`, "value": true},
			{"op": "replace", "path": `entitlements[value eq "ent2"].primary`, "value": true},
			{"op": "replace", "path": `roles[value eq "role2"].primary`, "value": true},
			{"op": "replace", "path": `x509Certificates[value eq "Y2VydDI="].primary`, "value": true},
		}
		if err := ApplyPatchOperations(u, ops); err != nil {
			t.Fatalf("ApplyPatchOperations failed: %v", err)
		}

		if u.Emails[0].PrimaryFlag || !u.Emails[1].PrimaryFlag {
			t.Errorf("emails primary flags = [%v, %v], want [false, true]", u.Emails[0].PrimaryFlag, u.Emails[1].PrimaryFlag)
		}
		if u.PhoneNumbers[0].PrimaryFlag || !u.PhoneNumbers[1].PrimaryFlag {
			t.Errorf("phoneNumbers primary flags = [%v, %v], want [false, true]", u.PhoneNumbers[0].PrimaryFlag, u.PhoneNumbers[1].PrimaryFlag)
		}
		if u.Addresses[0].PrimaryFlag || !u.Addresses[1].PrimaryFlag {
			t.Errorf("addresses primary flags = [%v, %v], want [false, true]", u.Addresses[0].PrimaryFlag, u.Addresses[1].PrimaryFlag)
		}
		if u.Ims[0].PrimaryFlag || !u.Ims[1].PrimaryFlag {
			t.Errorf("ims primary flags = [%v, %v], want [false, true]", u.Ims[0].PrimaryFlag, u.Ims[1].PrimaryFlag)
		}
		if u.Photos[0].PrimaryFlag || !u.Photos[1].PrimaryFlag {
			t.Errorf("photos primary flags = [%v, %v], want [false, true]", u.Photos[0].PrimaryFlag, u.Photos[1].PrimaryFlag)
		}
		if u.Entitlements[0].PrimaryFlag || !u.Entitlements[1].PrimaryFlag {
			t.Errorf("entitlements primary flags = [%v, %v], want [false, true]", u.Entitlements[0].PrimaryFlag, u.Entitlements[1].PrimaryFlag)
		}
		if u.Roles[0].PrimaryFlag || !u.Roles[1].PrimaryFlag {
			t.Errorf("roles primary flags = [%v, %v], want [false, true]", u.Roles[0].PrimaryFlag, u.Roles[1].PrimaryFlag)
		}
		if u.X509Certificates[0].PrimaryFlag || !u.X509Certificates[1].PrimaryFlag {
			t.Errorf("x509Certificates primary flags = [%v, %v], want [false, true]", u.X509Certificates[0].PrimaryFlag, u.X509Certificates[1].PrimaryFlag)
		}
	})

	t.Run("filtered replace without subAttr object containing primary:true demotes existing primary", func(t *testing.T) {
		u := newTestUser()
		u.Emails = []model.ScimUserEmail{
			{Value: "work@example.com", Type: "work", PrimaryFlag: true},
			{Value: "home@example.com", Type: "home", PrimaryFlag: false},
		}

		ops := []map[string]any{
			{
				"op":   "replace",
				"path": `emails[type eq "home"]`,
				"value": map[string]any{
					"value":   "home-updated@example.com",
					"primary": true,
				},
			},
		}
		if err := ApplyPatchOperations(u, ops); err != nil {
			t.Fatalf("ApplyPatchOperations failed: %v", err)
		}
		if u.Emails[0].PrimaryFlag {
			t.Errorf("expected work email primaryFlag=false, got true")
		}
		if !u.Emails[1].PrimaryFlag || u.Emails[1].Value != "home-updated@example.com" {
			t.Errorf("expected home email updated with primaryFlag=true, got %+v", u.Emails[1])
		}
	})

	t.Run("PATCH add new primary email demotes previously primary email", func(t *testing.T) {
		u := newTestUser()
		u.Emails = []model.ScimUserEmail{
			{Value: "work@example.com", Type: "work", PrimaryFlag: true},
		}

		ops := []map[string]any{
			{
				"op":   "add",
				"path": "emails",
				"value": []any{
					map[string]any{"value": "other@example.com", "type": "other", "primary": true},
				},
			},
		}
		if err := ApplyPatchOperations(u, ops); err != nil {
			t.Fatalf("ApplyPatchOperations failed: %v", err)
		}
		if len(u.Emails) != 2 {
			t.Fatalf("expected 2 emails, got %d", len(u.Emails))
		}
		if u.Emails[0].PrimaryFlag {
			t.Errorf("expected existing email primaryFlag to be demoted to false, got true")
		}
		if !u.Emails[1].PrimaryFlag {
			t.Errorf("expected newly added email primaryFlag=true, got false")
		}
	})

	t.Run("PATCH add without path adding primary phoneNumber demotes existing primary", func(t *testing.T) {
		u := newTestUser()
		u.PhoneNumbers = []model.ScimUserPhoneNumber{
			{Value: "111-2222", Type: "work", PrimaryFlag: true},
		}

		ops := []map[string]any{
			{
				"op": "add",
				"value": map[string]any{
					"phoneNumbers": []any{
						map[string]any{"value": "333-4444", "type": "mobile", "primary": true},
					},
				},
			},
		}
		if err := ApplyPatchOperations(u, ops); err != nil {
			t.Fatalf("ApplyPatchOperations failed: %v", err)
		}
		if len(u.PhoneNumbers) != 2 {
			t.Fatalf("expected 2 phoneNumbers, got %d", len(u.PhoneNumbers))
		}
		if u.PhoneNumbers[0].PrimaryFlag || !u.PhoneNumbers[1].PrimaryFlag {
			t.Errorf("phoneNumbers primary flags = [%v, %v], want [false, true]", u.PhoneNumbers[0].PrimaryFlag, u.PhoneNumbers[1].PrimaryFlag)
		}
	})
}

func TestStrictTypeMutabilityAndNoOpPatch(t *testing.T) {
	t.Run("PATCH replace active with non-boolean returns 400 invalidValue", func(t *testing.T) {
		u := newTestUser()
		err := ApplyPatchOperations(u, []map[string]any{
			{"op": "replace", "path": "active", "value": "not-a-boolean"},
		})
		if err == nil {
			t.Fatal("expected error for non-boolean active")
		}
		se, ok := err.(*ScimError)
		if !ok || se.Status != 400 || se.ScimType != "invalidValue" {
			t.Fatalf("got %v, want 400 invalidValue", err)
		}
	})

	t.Run("PATCH add with two primary=true emails returns 400 invalidValue", func(t *testing.T) {
		u := newTestUser()
		err := ApplyPatchOperations(u, []map[string]any{
			{
				"op":   "add",
				"path": "emails",
				"value": []any{
					map[string]any{"value": "one@example.com", "primary": true},
					map[string]any{"value": "two@example.com", "primary": true},
				},
			},
		})
		if err == nil {
			t.Fatal("expected error for multiple primary=true emails")
		}
		se, ok := err.(*ScimError)
		if !ok || se.Status != 400 || se.ScimType != "invalidValue" {
			t.Fatalf("got %v, want 400 invalidValue", err)
		}
	})

	t.Run("PATCH remove on required userName returns 400 mutability", func(t *testing.T) {
		u := newTestUser()
		err := ApplyPatchOperations(u, []map[string]any{
			{"op": "remove", "path": "userName"},
		})
		if err == nil {
			t.Fatal("expected error when removing required userName")
		}
		se, ok := err.(*ScimError)
		if !ok || se.Status != 400 || se.ScimType != "mutability" {
			t.Fatalf("got %v, want 400 mutability", err)
		}
	})

	t.Run("PATCH replace on readOnly manager.displayName returns 400 mutability", func(t *testing.T) {
		u := newTestUser()
		err := ApplyPatchOperations(u, []map[string]any{
			{"op": "replace", "path": EnterpriseSchemaURN + ":manager.displayName", "value": "Spoofed"},
		})
		if err == nil {
			t.Fatal("expected error when modifying readOnly manager.displayName")
		}
		se, ok := err.(*ScimError)
		if !ok || se.Status != 400 || se.ScimType != "mutability" {
			t.Fatalf("got %v, want 400 mutability", err)
		}
	})

	t.Run("ScimUserMutableEqual detects no-op PATCH and duplicate multi-valued add", func(t *testing.T) {
		u := newTestUser()
		dn := "Existing Display"
		u.DisplayName = &dn
		u.PhoneNumbers = []model.ScimUserPhoneNumber{{Value: "+155733333333", Type: "work"}}

		before := CloneScimUser(u)
		err := ApplyPatchOperations(u, []map[string]any{
			{"op": "replace", "path": "displayName", "value": "Existing Display"},
			{"op": "add", "path": "phoneNumbers", "value": []any{map[string]any{"value": "+155733333333", "type": "work"}}},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !ScimUserMutableEqual(before, u) {
			t.Fatal("expected ScimUserMutableEqual to be true for no-op PATCH")
		}
		if len(u.PhoneNumbers) != 1 {
			t.Fatalf("expected duplicate phoneNumber not to be appended, got %d items", len(u.PhoneNumbers))
		}
	})
}

func TestEnterpriseManagerVersionAgnosticRefAndConflict_RFC7643_2_4(t *testing.T) {
	mgrA := "11111111-1111-1111-1111-111111111111"
	mgrB := "22222222-2222-2222-2222-222222222222"

	// 1. ApplyFromScimInput: $ref-only manager (v1 URI) extracts manager.value
	u := newTestUser()
	if err := ApplyFromScimInput(u, map[string]any{
		"userName": "emp1@example.com",
		EnterpriseSchemaURN: map[string]any{
			"manager": map[string]any{
				"$ref": "https://legacy.idp.example/scim/v1/Users/" + mgrA,
			},
		},
	}); err != nil {
		t.Fatalf("ApplyFromScimInput $ref-only manager failed: %v", err)
	}
	assertStringPtrEquals(t, "managerValue", u.EnterpriseManagerValue, mgrA)

	// 2. ApplyFromScimInput: conflicting value vs $ref UUID -> 400 invalidValue
	if err := ApplyFromScimInput(newTestUser(), map[string]any{
		"userName": "emp2@example.com",
		EnterpriseSchemaURN: map[string]any{
			"manager": map[string]any{
				"value": mgrA,
				"$ref":  "/Users/" + mgrB,
			},
		},
	}); err == nil {
		t.Fatal("expected 400 invalidValue for conflicting manager.value and manager.$ref")
	} else if se, ok := err.(*ScimError); !ok || se.Status != 400 || se.ScimType != "invalidValue" {
		t.Fatalf("got %v, want 400 invalidValue", err)
	}

	// 3. ApplyPatchOperations: manager.$ref path with omitted-version URI updates EnterpriseManagerValue
	if err := ApplyPatchOperations(u, []map[string]any{
		{"op": "replace", "path": EnterpriseSchemaURN + ":manager.$ref", "value": "/Users/" + mgrB},
	}); err != nil {
		t.Fatalf("PATCH manager.$ref failed: %v", err)
	}
	assertStringPtrEquals(t, "managerValue", u.EnterpriseManagerValue, mgrB)

	// 4. ApplyPatchOperations: manager object with $ref-only v1 URI updates EnterpriseManagerValue
	if err := ApplyPatchOperations(u, []map[string]any{
		{"op": "replace", "path": EnterpriseSchemaURN + ":manager", "value": map[string]any{
			"$ref": "https://legacy.idp.example/scim/v1/Users/" + mgrA,
		}},
	}); err != nil {
		t.Fatalf("PATCH manager $ref-only object failed: %v", err)
	}
	assertStringPtrEquals(t, "managerValue", u.EnterpriseManagerValue, mgrA)

	// 5. ApplyPatchOperations: conflicting value vs $ref UUID -> 400 invalidValue
	if err := ApplyPatchOperations(u, []map[string]any{
		{"op": "replace", "path": EnterpriseSchemaURN + ":manager", "value": map[string]any{
			"value": mgrA,
			"$ref":  "https://legacy.idp.example/scim/v1/Users/" + mgrB,
		}},
	}); err == nil {
		t.Fatal("expected 400 invalidValue on PATCH manager with conflicting value and $ref")
	} else if se, ok := err.(*ScimError); !ok || se.Status != 400 || se.ScimType != "invalidValue" {
		t.Fatalf("got %v, want 400 invalidValue", err)
	}
}

func TestApplyPatchOperations_RejectsNonASCIIUnicodeFoldedAttributeAndPathNames(t *testing.T) {
	t.Parallel()

	makeSeededUser := func() *model.ScimUser {
		u := newTestUser()
		u.Emails = []model.ScimUserEmail{{Value: "alice@example.com", Type: "work"}}
		u.PhoneNumbers = []model.ScimUserPhoneNumber{{Value: "+15551234567", Type: "work"}}
		u.Addresses = []model.ScimUserAddress{{StreetAddress: "1 Main St", PostalCode: "78701", Type: "work"}}
		u.Ims = []model.ScimUserIm{{Value: "alice_im", Type: "aim"}}
		u.Photos = []model.ScimUserPhoto{{Value: "https://example.com/p.png", Type: "photo"}}
		u.Entitlements = []model.ScimUserEntitlement{{Value: "ent1", Type: "work"}}
		u.Roles = []model.ScimUserRole{{Value: "admin", Type: "work"}}
		u.X509Certificates = []model.ScimUserX509Certificate{{Value: "dGVzdA==", Type: "work"}}
		return u
	}

	cases := []struct {
		name string
		op   map[string]any
	}{
		// remove with Unicode Kelvin U+212A ('K') and Latin Small Letter Long S U+017F ('ſ')
		{"remove nicKname", map[string]any{"op": "remove", "path": "nic\u212Aname"}},
		{"remove emailſ", map[string]any{"op": "remove", "path": "email\u017f"}},
		{"remove uſerName", map[string]any{"op": "remove", "path": "u\u017ferName"}},

		// filtered value paths with non-ASCII collection name
		{"replace emailſ[type eq work].value", map[string]any{"op": "replace", "path": "email\u017f[type eq \"work\"].value", "value": "x@example.com"}},
		{"add emailſ[type eq work]", map[string]any{"op": "add", "path": "email\u017f[type eq \"work\"]", "value": map[string]any{"value": "x@example.com"}}},
		{"remove emailſ[type eq work]", map[string]any{"op": "remove", "path": "email\u017f[type eq \"work\"]"}},

		// filter attribute names with Unicode Kelvin U+212A / Long S U+017F across replace/add/remove
		{"replace emails[tyKe eq work]", map[string]any{"op": "replace", "path": "emails[ty\u212Ae eq \"work\"]", "value": map[string]any{"display": "Work"}}},
		{"remove emails[tyKe eq work]", map[string]any{"op": "remove", "path": "emails[ty\u212Ae eq \"work\"]"}},
		{"add emails[diſplay eq Work].value", map[string]any{"op": "add", "path": "emails[di\u017fplay eq \"Work\"].value", "value": "b@example.com"}},
		{"replace addresses[poſtalCode eq 78701].locality", map[string]any{"op": "replace", "path": "addresses[po\u017ftalCode eq \"78701\"].locality", "value": "Austin"}},

		// sub-attributes with U+017F ('ſ') across all multi-valued collections (both path suffix and object map keys)
		{"emails sub-attr diſplay", map[string]any{"op": "replace", "path": `emails[type eq "work"].di` + "\u017f" + `play`, "value": "Work"}},
		{"emails map key diſplay", map[string]any{"op": "replace", "path": `emails[type eq "work"]`, "value": map[string]any{"di\u017fplay": "Work"}}},
		{"phoneNumbers sub-attr diſplay", map[string]any{"op": "replace", "path": `phoneNumbers[type eq "work"].di` + "\u017f" + `play`, "value": "Work"}},
		{"addresses sub-attr streetAddreſſ", map[string]any{"op": "replace", "path": `addresses[type eq "work"].streetAddre` + "\u017f\u017f", "value": "2 Main St"}},
		{"addresses sub-attr poſtalCode", map[string]any{"op": "replace", "path": `addresses[type eq "work"].po` + "\u017f" + `talCode`, "value": "78702"}},
		{"addresses map key streetAddreſſ", map[string]any{"op": "replace", "path": `addresses[type eq "work"]`, "value": map[string]any{"streetAddre\u017f\u017f": "2 Main St"}}},
		{"ims sub-attr diſplay", map[string]any{"op": "replace", "path": `ims[type eq "aim"].di` + "\u017f" + `play`, "value": "IM"}},
		{"photos sub-attr diſplay", map[string]any{"op": "replace", "path": `photos[type eq "photo"].di` + "\u017f" + `play`, "value": "Pic"}},
		{"entitlements sub-attr diſplay", map[string]any{"op": "replace", "path": `entitlements[type eq "work"].di` + "\u017f" + `play`, "value": "Ent"}},
		{"roles sub-attr diſplay", map[string]any{"op": "replace", "path": `roles[type eq "work"].di` + "\u017f" + `play`, "value": "Role"}},
		{"x509Certificates sub-attr diſplay", map[string]any{"op": "replace", "path": `x509Certificates[type eq "work"].di` + "\u017f" + `play`, "value": "Cert"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ApplyPatchOperations(makeSeededUser(), []map[string]any{tc.op})
			se, ok := err.(*ScimError)
			if !ok || se.Status != 400 || se.ScimType != "invalidPath" {
				t.Fatalf("%s: got %T %v, want 400 invalidPath", tc.name, err, err)
			}
		})
	}

	// Also verify valid filtered add with ASCII case-folded collection & filter still works cleanly.
	uValid := makeSeededUser()
	if err := ApplyPatchOperations(uValid, []map[string]any{
		{"op": "add", "path": `EMAILS[TYPE eq "work"].DISPLAY`, "value": "Work Primary"},
		{"op": "add", "path": `EMAILS[TYPE eq "work"]`, "value": map[string]any{"value": "second@example.com", "type": "home"}},
	}); err != nil {
		t.Fatalf("expected valid ASCII case-folded filtered add to succeed, got %v", err)
	}
}

func TestApplyPatchOperations_RejectsEmptyAndWhitespaceUserName(t *testing.T) {
	cases := []struct {
		name string
		op   map[string]any
	}{
		{"replace empty", map[string]any{"op": "replace", "path": "userName", "value": ""}},
		{"replace whitespace", map[string]any{"op": "replace", "path": "userName", "value": "   "}},
		{"add whitespace", map[string]any{"op": "add", "path": "userName", "value": "\t \n"}},
		{"pathless replace whitespace", map[string]any{"op": "replace", "value": map[string]any{"userName": "   "}}},
		{"replace null", map[string]any{"op": "replace", "path": "userName", "value": nil}},
		{"replace non-string", map[string]any{"op": "replace", "path": "userName", "value": 123}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := &model.ScimUser{UserName: "alice@example.com"}
			err := ApplyPatchOperations(u, []map[string]any{tc.op})
			se, ok := err.(*ScimError)
			if !ok || se.Status != 400 || se.ScimType != "invalidValue" {
				t.Fatalf("%s: got %T %v, want 400 invalidValue", tc.name, err, err)
			}
			if u.UserName != "alice@example.com" {
				t.Fatalf("%s: userName mutated to %q", tc.name, u.UserName)
			}
		})
	}
}


