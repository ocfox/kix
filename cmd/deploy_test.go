package cmd

import (
	"bytes"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/ocfox/kix/profile"
)

// currentUserSecret describes a secret this test can actually write.
func currentUserSecret(t *testing.T, name string) profile.Secret {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Fatalf("LookupGroupId: %v", err)
	}
	return profile.Secret{Name: name, Mode: "0400", Owner: u.Username, Group: g.Name}
}

func TestActivateGenerationPointsTheSymlinkAtIt(t *testing.T) {
	base := t.TempDir()
	// The generations live under their own directory, as they do on a host:
	// pruning sweeps that directory, and the symlink must not be in it.
	genDir := filepath.Join(base, "generations", "1")
	if err := os.MkdirAll(genDir, 0o751); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	link := filepath.Join(base, "current")

	secrets := map[string]profile.Secret{"one": currentUserSecret(t, "one")}
	plain := map[string][]byte{"one": []byte("payload")}

	if err := activateGeneration(genDir, link, secrets, plain); err != nil {
		t.Fatalf("activateGeneration: %v", err)
	}

	target, err := os.Readlink(link)
	if err != nil {
		t.Fatalf("Readlink: %v", err)
	}
	if target != genDir {
		t.Errorf("symlink points at %q, want %q", target, genDir)
	}
	if _, err := os.Stat(filepath.Join(genDir, "one")); err != nil {
		t.Errorf("secret not deployed: %v", err)
	}
}

// A generation nothing points at still holds plaintext, and on ramfs it holds
// it until the machine reboots.
func TestActivateGenerationRemovesItselfWhenASecretFails(t *testing.T) {
	base := t.TempDir()
	// The generations live under their own directory, as they do on a host:
	// pruning sweeps that directory, and the symlink must not be in it.
	genDir := filepath.Join(base, "generations", "1")
	if err := os.MkdirAll(genDir, 0o751); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	link := filepath.Join(base, "current")

	good := currentUserSecret(t, "good")
	bad := currentUserSecret(t, "bad")
	bad.Owner = "nobody-by-this-name"

	secrets := map[string]profile.Secret{"good": good, "bad": bad}
	plain := map[string][]byte{"good": []byte("payload"), "bad": []byte("payload")}

	if err := activateGeneration(genDir, link, secrets, plain); err == nil {
		t.Fatal("activateGeneration accepted a secret it could not write")
	}

	if _, err := os.Stat(genDir); !os.IsNotExist(err) {
		t.Errorf("the failed generation is still there: %v", err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Error("the symlink was pointed at a failed generation")
	}
}

func TestHostKeyIdentitiesSupportsSSHAndNativeAgeKeys(t *testing.T) {
	dir := t.TempDir()

	sshPath := filepath.Join(dir, "ssh_host_ed25519_key")
	if err := os.WriteFile(sshPath, sshKeyPEM(t, ""), 0o600); err != nil {
		t.Fatal(err)
	}

	x25519ID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	x25519Path := filepath.Join(dir, "x25519.key")
	if err := os.WriteFile(x25519Path, []byte("# public key: "+x25519ID.Recipient().String()+"\n"+x25519ID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pqID, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pqPath := filepath.Join(dir, "host.key")
	if err := os.WriteFile(pqPath, []byte("# created: test\n# public key: "+pqID.Recipient().String()+"\n"+pqID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	garbagePath := filepath.Join(dir, "unsupported.key")
	if err := os.WriteFile(garbagePath, []byte("not-a-valid-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	idents := hostKeyIdentities(&profile.Profile{
		HostKeys: []profile.HostKey{
			{Path: filepath.Join(dir, "missing.key")},
			{Path: garbagePath},
			{Path: sshPath},
			{Path: x25519Path},
			{Path: pqPath},
		},
	})
	if len(idents) != 3 {
		t.Fatalf("got %d identities, want 3", len(idents))
	}

	r, err := parseRecipient(pqID.Recipient().String(), nil)
	if err != nil {
		t.Fatalf("parseRecipient: %v", err)
	}
	var ct bytes.Buffer
	w, err := age.Encrypt(&ct, r)
	if err != nil {
		t.Fatalf("age.Encrypt: %v", err)
	}
	if _, err := io.WriteString(w, "pq-host-secret"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	ptReader, err := age.Decrypt(bytes.NewReader(ct.Bytes()), idents...)
	if err != nil {
		t.Fatalf("age.Decrypt with hostKeyIdentities: %v", err)
	}
	got, err := io.ReadAll(ptReader)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "pq-host-secret" {
		t.Errorf("decrypted %q, want %q", got, "pq-host-secret")
	}
}
