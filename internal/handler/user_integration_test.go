package handler

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestCreateAndGetUser(t *testing.T) {
	env := setupTestEnv(t)

	wsID := uuid.New()
	token := generateToken()
	seedWorkspaceAndToken(t, env.ctx, wsID, token)

	// Create user
	body := `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "testuser@example.com",
		"displayName": "Test User",
		"active": true,
		"emails": [{"value": "testuser@example.com", "type": "work", "primary": true}]
	}`
	resp := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, body)
	respBody := readBody(t, resp)

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, respBody)
	}

	var created map[string]any
	if err := json.Unmarshal([]byte(respBody), &created); err != nil {
		t.Fatalf("unmarshal create response: %v", err)
	}
	userID, ok := created["id"].(string)
	if !ok || userID == "" {
		t.Fatal("created user missing id")
	}

	// Get user
	resp = doRequest(t, http.MethodGet, scimURL(env.server.URL, wsID, "/Users/"+userID), token, "")
	respBody = readBody(t, resp)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, respBody)
	}
	if !strings.Contains(respBody, "testuser@example.com") {
		t.Fatal("get response missing userName")
	}

	// POST /Users/.search with empty body returns 200 ListResponse (consistent with /Groups/.search and /.search)
	searchResp := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users/.search"), token, "")
	searchBody := readBody(t, searchResp)
	if searchResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for empty POST /Users/.search, got %d: %s", searchResp.StatusCode, searchBody)
	}
	if !strings.Contains(searchBody, "testuser@example.com") {
		t.Fatalf("empty POST /Users/.search response missing created user: %s", searchBody)
	}
}

func TestListUsers(t *testing.T) {
	env := setupTestEnv(t)

	wsID := uuid.New()
	token := generateToken()
	seedWorkspaceAndToken(t, env.ctx, wsID, token)

	// Create users via API
	for _, un := range []string{"listuser1@example.com", "listuser2@example.com"} {
		body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + un + `","displayName":"` + un + `","active":true}`
		r := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, body)
		readBody(t, r)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("seed user %s: expected 201, got %d", un, r.StatusCode)
		}
	}

	resp := doRequest(t, http.MethodGet, scimURL(env.server.URL, wsID, "/Users"), token, "")
	respBody := readBody(t, resp)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, respBody)
	}
	if !strings.Contains(respBody, "listuser1@example.com") || !strings.Contains(respBody, "listuser2@example.com") {
		t.Fatalf("list response missing users: %s", respBody)
	}
}

func TestListUsersFilterMultiValuedJsonAttributes(t *testing.T) {
	env := setupTestEnv(t)

	wsID := uuid.New()
	token := generateToken()
	seedWorkspaceAndToken(t, env.ctx, wsID, token)

	// Create user1 with work email via API
	u1Body := `{
		"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName":"user1","displayName":"user1","active":true,
		"emails":[{"value":"user1@work.com","type":"work","primary":true}]
	}`
	r1 := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, u1Body)
	readBody(t, r1)
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("seed user1: expected 201, got %d", r1.StatusCode)
	}

	// Create user2 with home email via API
	u2Body := `{
		"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName":"user2","displayName":"user2","active":true,
		"emails":[{"value":"user2@home.com","type":"home","primary":false}]
	}`
	r2 := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, u2Body)
	readBody(t, r2)
	if r2.StatusCode != http.StatusCreated {
		t.Fatalf("seed user2: expected 201, got %d", r2.StatusCode)
	}

	// Filter by emails.value eq "user1@work.com"
	resp := doRequest(t, http.MethodGet,
		scimURL(env.server.URL, wsID, "/Users?filter=emails.value+eq+%22user1%40work.com%22"), token, "")
	respBody := readBody(t, resp)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, respBody)
	}
	if !strings.Contains(respBody, `"user1"`) {
		t.Fatal("filter response should contain user1")
	}
	if strings.Contains(respBody, `"user2"`) {
		t.Fatal("filter response should not contain user2")
	}

	// Filter by emails.type eq "home"
	resp = doRequest(t, http.MethodGet,
		scimURL(env.server.URL, wsID, `/Users?filter=emails.type+eq+%22home%22`), token, "")
	respBody = readBody(t, resp)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, respBody)
	}
	if !strings.Contains(respBody, `"user2"`) {
		t.Fatal("filter response should contain user2")
	}
	if strings.Contains(respBody, `"user1"`) {
		t.Fatal("filter response should not contain user1")
	}

	testCases := []struct {
		name        string
		filter      string
		expectCode  int
		wantUsers   []string
		rejectUsers []string
	}{
		{
			name:        "canonical RFC value-path: type eq work and value eq",
			filter:      `emails[type eq "work"].value eq "user1@work.com"`,
			expectCode:  http.StatusOK,
			wantUsers:   []string{"user1"},
			rejectUsers: []string{"user2"},
		},
		{
			name:        "boolean inner value-path: primary eq true and value eq",
			filter:      `emails[primary eq true].value eq "user1@work.com"`,
			expectCode:  http.StatusOK,
			wantUsers:   []string{"user1"},
			rejectUsers: []string{"user2"},
		},
		{
			name:        "inverted order: value eq and type eq",
			filter:      `emails[value eq "user1@work.com"].type eq "work"`,
			expectCode:  http.StatusOK,
			wantUsers:   []string{"user1"},
			rejectUsers: []string{"user2"},
		},
		{
			name:        "boolean subAttr ne: primary ne true excludes primary user",
			filter:      `emails[type eq "work"].primary ne true`,
			expectCode:  http.StatusOK,
			wantUsers:   nil,
			rejectUsers: []string{"user1", "user2"},
		},
		{
			name:        "boolean subAttr eq false: matches user2",
			filter:      `emails[type eq "home"].primary eq false`,
			expectCode:  http.StatusOK,
			wantUsers:   []string{"user2"},
			rejectUsers: []string{"user1"},
		},
		{
			name:        "boolean inner pr: presence check does not produce false constraint",
			filter:      `emails[primary pr].value eq "user1@work.com"`,
			expectCode:  http.StatusOK,
			wantUsers:   []string{"user1"},
			rejectUsers: []string{"user2"},
		},
		{
			name:        "unknown sub-attribute inside value path: rejected as 400",
			filter:      `emails[active eq true].value eq "user1@work.com"`,
			expectCode:  http.StatusBadRequest,
			wantUsers:   nil,
			rejectUsers: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := doRequest(t, http.MethodGet,
				scimURL(env.server.URL, wsID, "/Users?filter="+url.QueryEscape(tc.filter)), token, "")
			body := readBody(t, r)
			if r.StatusCode != tc.expectCode {
				t.Fatalf("expected status %d, got %d: %s", tc.expectCode, r.StatusCode, body)
			}
			for _, u := range tc.wantUsers {
				if !strings.Contains(body, `"`+u+`"`) {
					t.Fatalf("expected response to contain user %s, got: %s", u, body)
				}
			}
			for _, u := range tc.rejectUsers {
				if strings.Contains(body, `"`+u+`"`) {
					t.Fatalf("expected response to NOT contain user %s, got: %s", u, body)
				}
			}
		})
	}
}

func TestReplaceUser(t *testing.T) {
	env := setupTestEnv(t)

	wsID := uuid.New()
	token := generateToken()
	seedWorkspaceAndToken(t, env.ctx, wsID, token)

	// Create user first
	createBody := `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "replace@example.com",
		"displayName": "Before Replace",
		"active": true
	}`
	resp := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, createBody)
	respBody := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: expected 201, got %d: %s", resp.StatusCode, respBody)
	}

	var created map[string]any
	json.Unmarshal([]byte(respBody), &created)
	userID := created["id"].(string)
	etag := resp.Header.Get("ETag")

	// Replace user
	replaceBody := `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "replace@example.com",
		"displayName": "After Replace",
		"active": true
	}`
	req, _ := http.NewRequest(http.MethodPut, scimURL(env.server.URL, wsID, "/Users/"+userID), strings.NewReader(replaceBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/scim+json")
	req.Header.Set("If-Match", etag)
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("replace request: %v", err)
	}
	respBody = readBody(t, resp2)

	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("replace: expected 200, got %d: %s", resp2.StatusCode, respBody)
	}
	if !strings.Contains(respBody, "After Replace") {
		t.Fatal("replace response missing updated displayName")
	}
}

func TestReplaceUser_MissingUserNameReturns400AndPreservesState(t *testing.T) {
	env := setupTestEnv(t)

	wsID := uuid.New()
	token := generateToken()
	seedWorkspaceAndToken(t, env.ctx, wsID, token)

	createBody := `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "required.put@example.com",
		"displayName": "Before",
		"active": true
	}`
	resp := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, createBody)
	respBody := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: expected 201, got %d: %s", resp.StatusCode, respBody)
	}

	var created map[string]any
	if err := json.Unmarshal([]byte(respBody), &created); err != nil {
		t.Fatalf("unmarshal create: %v", err)
	}
	userID := created["id"].(string)
	initialETag := resp.Header.Get("ETag")
	if initialETag == "" {
		t.Fatal("create response missing ETag header")
	}

	putBody := `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"displayName": "After"
	}`
	putResp := doRequest(t, http.MethodPut, scimURL(env.server.URL, wsID, "/Users/"+userID), token, putBody)
	putRespBody := readBody(t, putResp)
	if putResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT without userName: expected 400, got %d: %s", putResp.StatusCode, putRespBody)
	}

	var errResp map[string]any
	if err := json.Unmarshal([]byte(putRespBody), &errResp); err != nil {
		t.Fatalf("unmarshal error response: %v", err)
	}
	if errResp["status"] != "400" || errResp["scimType"] != "invalidValue" {
		t.Fatalf("got status=%v scimType=%v, want 400 invalidValue", errResp["status"], errResp["scimType"])
	}

	getResp := doRequest(t, http.MethodGet, scimURL(env.server.URL, wsID, "/Users/"+userID), token, "")
	getRespBody := readBody(t, getResp)
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET after rejected PUT: expected 200, got %d: %s", getResp.StatusCode, getRespBody)
	}
	if getResp.Header.Get("ETag") != initialETag {
		t.Fatalf("ETag changed after rejected PUT: got %q, want %q", getResp.Header.Get("ETag"), initialETag)
	}

	var stored map[string]any
	if err := json.Unmarshal([]byte(getRespBody), &stored); err != nil {
		t.Fatalf("unmarshal GET: %v", err)
	}
	if stored["userName"] != "required.put@example.com" || stored["displayName"] != "Before" {
		t.Fatalf("stored state mutated after rejected PUT: userName=%v displayName=%v", stored["userName"], stored["displayName"])
	}
}

func TestPatchUser(t *testing.T) {
	env := setupTestEnv(t)

	wsID := uuid.New()
	token := generateToken()
	seedWorkspaceAndToken(t, env.ctx, wsID, token)

	// Create user
	createBody := `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "patch@example.com",
		"displayName": "Before Patch",
		"active": true
	}`
	resp := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, createBody)
	respBody := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: expected 201, got %d: %s", resp.StatusCode, respBody)
	}

	var created map[string]any
	json.Unmarshal([]byte(respBody), &created)
	userID := created["id"].(string)

	// Patch user
	patchBody := `{
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [{
			"op": "replace",
			"path": "displayName",
			"value": "After Patch"
		}]
	}`
	resp = doRequest(t, http.MethodPatch, scimURL(env.server.URL, wsID, "/Users/"+userID), token, patchBody)
	respBody = readBody(t, resp)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch: expected 200, got %d: %s", resp.StatusCode, respBody)
	}
	if !strings.Contains(respBody, "After Patch") {
		t.Fatal("patch response missing updated displayName")
	}
}

func TestDeleteUser(t *testing.T) {
	env := setupTestEnv(t)

	wsID := uuid.New()
	token := generateToken()
	seedWorkspaceAndToken(t, env.ctx, wsID, token)

	// Create user
	createBody := `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "delete@example.com",
		"displayName": "To Delete",
		"active": true
	}`
	resp := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, createBody)
	respBody := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: expected 201, got %d: %s", resp.StatusCode, respBody)
	}

	var created map[string]any
	json.Unmarshal([]byte(respBody), &created)
	userID := created["id"].(string)

	// Delete user
	resp = doRequest(t, http.MethodDelete, scimURL(env.server.URL, wsID, "/Users/"+userID), token, "")
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete: expected 204, got %d", resp.StatusCode)
	}

	// Verify user is gone
	resp = doRequest(t, http.MethodGet, scimURL(env.server.URL, wsID, "/Users/"+userID), token, "")
	readBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("get after delete: expected 404, got %d", resp.StatusCode)
	}
}

func TestUserNameUniqueness(t *testing.T) {
	env := setupTestEnv(t)

	wsID := uuid.New()
	token := generateToken()
	seedWorkspaceAndToken(t, env.ctx, wsID, token)

	body := `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "duplicate@example.com",
		"active": true
	}`
	resp := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, body)
	readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first create: expected 201, got %d", resp.StatusCode)
	}

	// Same userName should fail
	resp = doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, body)
	respBody := readBody(t, resp)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate create: expected 409, got %d: %s", resp.StatusCode, respBody)
	}

	// Create another user with a distinct userName
	user2Body := `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "user2@example.com",
		"active": true
	}`
	resp = doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, user2Body)
	respBody = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("second create: expected 201, got %d", resp.StatusCode)
	}
	var user2 map[string]any
	json.Unmarshal([]byte(respBody), &user2)
	user2ID := user2["id"].(string)

	// PATCH user2 to duplicate@example.com must return 409 Conflict
	patchBody := `{
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [
			{"op": "replace", "path": "userName", "value": "duplicate@example.com"}
		]
	}`
	resp = doRequest(t, http.MethodPatch, scimURL(env.server.URL, wsID, "/Users/"+user2ID), token, patchBody)
	respBody = readBody(t, resp)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate patch: expected 409, got %d: %s", resp.StatusCode, respBody)
	}
}

// TestUserNameRequiredOnPatch asserts that a PATCH clearing userName is rejected
// identically on the direct and bulk paths. userName is REQUIRED (RFC 7643 §4.1),
// and the guard lives in scim.ApplyPatchOperations so both handlers inherit it.
func TestUserNameRequiredOnPatch(t *testing.T) {
	env := setupTestEnv(t)

	wsID := uuid.New()
	token := generateToken()
	seedWorkspaceAndToken(t, env.ctx, wsID, token)

	createUser := func(userName string) string {
		body := `{
			"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
			"userName": "` + userName + `",
			"active": true
		}`
		resp := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, body)
		respBody := readBody(t, resp)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create %s: expected 201, got %d: %s", userName, resp.StatusCode, respBody)
		}
		var created map[string]any
		if err := json.Unmarshal([]byte(respBody), &created); err != nil {
			t.Fatalf("unmarshal create response: %v", err)
		}
		return created["id"].(string)
	}

	const patchOp = `{
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [
			{"op": "replace", "path": "userName", "value": ""}
		]
	}`

	// Direct PATCH must be rejected outright.
	directID := createUser("patch-direct@example.com")
	resp := doRequest(t, http.MethodPatch, scimURL(env.server.URL, wsID, "/Users/"+directID), token, patchOp)
	respBody := readBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("direct patch: expected 400, got %d: %s", resp.StatusCode, respBody)
	}

	// Bulk PATCH must report the same failure for the operation, not silently
	// persist an empty userName.
	bulkID := createUser("patch-bulk@example.com")
	bulkBody := `{
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
		"Operations": [
			{"method": "PATCH", "path": "/Users/` + bulkID + `", "data": ` + patchOp + `}
		]
	}`
	resp = doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Bulk"), token, bulkBody)
	respBody = readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bulk patch: expected 200 envelope, got %d: %s", resp.StatusCode, respBody)
	}
	var bulkResult map[string]any
	if err := json.Unmarshal([]byte(respBody), &bulkResult); err != nil {
		t.Fatalf("unmarshal bulk response: %v", err)
	}
	ops, _ := bulkResult["Operations"].([]any)
	if len(ops) != 1 {
		t.Fatalf("bulk patch: expected 1 operation result, got %d: %s", len(ops), respBody)
	}
	if status, _ := ops[0].(map[string]any)["status"].(string); status != "400" {
		t.Fatalf("bulk patch: expected operation status 400, got %v: %s", status, respBody)
	}

	// The stored resource must still carry its original userName.
	resp = doRequest(t, http.MethodGet, scimURL(env.server.URL, wsID, "/Users/"+bulkID), token, "")
	respBody = readBody(t, resp)
	var fetched map[string]any
	if err := json.Unmarshal([]byte(respBody), &fetched); err != nil {
		t.Fatalf("unmarshal fetched user: %v", err)
	}
	if fetched["userName"] != "patch-bulk@example.com" {
		t.Fatalf("bulk patch corrupted userName: got %q", fetched["userName"])
	}
}

func TestV5PasswordConstraintsEmptyAndBcryptPrefix(t *testing.T) {
	env := setupTestEnv(t)

	wsID := uuid.New()
	token := generateToken()
	seedWorkspaceAndToken(t, env.ctx, wsID, token)

	// 1. Empty password "" in POST returns 400 invalidValue (not 500 check_violation)
	resp := doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "emptypw@example.com",
		"password": ""
	}`)
	respBody := readBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(respBody, `"invalidValue"`) {
		t.Fatalf("expected 400 invalidValue for empty password on POST, got %d: %s", resp.StatusCode, respBody)
	}

	// 2. "$2a$hello" in POST hashes cleanly and satisfies V5 chk_scim_users_password_bcrypt
	resp = doRequest(t, http.MethodPost, scimURL(env.server.URL, wsID, "/Users"), token, `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "bcryptprefix@example.com",
		"password": "$2a$hello"
	}`)
	respBody = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created for $2a$hello password, got %d: %s", resp.StatusCode, respBody)
	}
	var created map[string]any
	if err := json.Unmarshal([]byte(respBody), &created); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	userID := created["id"].(string)

	// 3. Empty password "" in PUT and PATCH returns 400 invalidValue
	resp = doRequest(t, http.MethodPut, scimURL(env.server.URL, wsID, "/Users/"+userID), token, `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "bcryptprefix@example.com",
		"password": ""
	}`)
	respBody = readBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(respBody, `"invalidValue"`) {
		t.Fatalf("expected 400 invalidValue for empty password on PUT, got %d: %s", resp.StatusCode, respBody)
	}

	resp = doRequest(t, http.MethodPatch, scimURL(env.server.URL, wsID, "/Users/"+userID), token, `{
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [{"op": "replace", "path": "password", "value": ""}]
	}`)
	respBody = readBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(respBody, `"invalidValue"`) {
		t.Fatalf("expected 400 invalidValue for empty password on PATCH, got %d: %s", resp.StatusCode, respBody)
	}

	// 4. PATCH remove password sets NULL cleanly (200 OK)
	resp = doRequest(t, http.MethodPatch, scimURL(env.server.URL, wsID, "/Users/"+userID), token, `{
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [{"op": "remove", "path": "password"}]
	}`)
	respBody = readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for PATCH remove password, got %d: %s", resp.StatusCode, respBody)
	}
}
