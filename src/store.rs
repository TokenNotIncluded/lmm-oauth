use super::client::{self, Credential, Issuer, Result};
use reqwest::blocking::Client;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) struct Account {
    dir: PathBuf,
    name: String,
}

impl Account {
    pub(crate) fn new(dir: &Path, name: &str) -> Result<Self> {
        if !dir.is_absolute()
            || name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("expected an absolute accounts directory and a simple account name");
        }
        Ok(Self {
            dir: dir.to_owned(),
            name: name.into(),
        })
    }

    pub(crate) fn create_dir(&self) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir)
                .map_err(|_| "could not create the credentials directory")?;
            self.verify_dir()
        }
        #[cfg(not(unix))]
        Err("native credential storage for this platform is not available")
    }

    fn verify_dir(&self) -> Result<()> {
        let metadata =
            fs::symlink_metadata(&self.dir).map_err(|_| "LMM account directory unavailable")?;
        if metadata.is_dir() && private(&metadata) {
            Ok(())
        } else {
            Err("LMM account directory must be private and must not be a symbolic link")
        }
    }

    fn path(&self, extension: &str) -> PathBuf {
        self.dir.join(format!("{}.{}", self.name, extension))
    }

    fn lock(&self, deadline: Instant) -> Result<File> {
        self.verify_dir()?;
        let path = self.path("lock");
        let file = match private_create(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                open_private(&path, true)?
            }
            Err(_) => return Err("could not lock the LMM account"),
        };
        let deadline = deadline.min(Instant::now() + Duration::from_secs(30));
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return Err("could not lock the LMM account"),
            }
        }
        Ok(file)
    }

    fn read(&self, issuer: &Issuer) -> Result<Credential> {
        let file = open_private(&self.path("json"), false)
            .map_err(|_| "LMM account unavailable; run lmm-oauth login")?;
        let mut bytes = Vec::new();
        file.take(65_537)
            .read_to_end(&mut bytes)
            .map_err(|_| "could not read LMM credentials")?;
        if bytes.len() > 65_536 {
            return Err("invalid LMM credentials");
        }
        let credential: Credential =
            serde_json::from_slice(&bytes).map_err(|_| "invalid LMM credentials")?;
        credential.verify(issuer)?;
        Ok(credential)
    }

    fn persist(&self, credential: &Credential) -> Result<()> {
        let mut temp = tempfile::NamedTempFile::new_in(&self.dir)
            .map_err(|_| "could not open a private credential file")?;
        serde_json::to_writer(temp.as_file_mut(), credential)
            .map_err(|_| "could not save LMM credentials")?;
        temp.as_file()
            .sync_all()
            .map_err(|_| "could not sync LMM credentials")?;
        temp.persist(self.path("json"))
            .map_err(|_| "could not replace LMM credentials")?;
        self.sync_dir()
    }

    fn sync_dir(&self) -> Result<()> {
        File::open(&self.dir)
            .and_then(|file| file.sync_all())
            .map_err(|_| "could not sync the LMM account directory")
    }

    fn clear_marker(&self) -> Result<()> {
        match fs::remove_file(self.path("refresh-pending")) {
            Ok(()) => self.sync_dir(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("could not clear the OAuth refresh marker"),
        }
    }

    pub(crate) fn install(&self, credential: &Credential) -> Result<()> {
        let _lock = self.lock(Instant::now() + Duration::from_secs(30))?;
        self.persist(credential)?;
        self.clear_marker()
    }

    pub(crate) fn usable(
        &self,
        issuer: &Issuer,
        http: &Client,
        deadline: Instant,
    ) -> Result<Credential> {
        let _lock = self.lock(deadline)?;
        if Instant::now() >= deadline {
            return Err("LMM account review timed out");
        }
        let current = self.read(issuer)?;
        let expected = client::challenge(&current.refresh);
        let marker = self.path("refresh-pending");
        if marker.exists() {
            let mut stored = String::new();
            open_private(&marker, false)?
                .take(128)
                .read_to_string(&mut stored)
                .map_err(|_| "could not inspect the LMM refresh marker")?;
            if stored == expected
                || stored.len() != 43
                || !stored
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err("a previous OAuth refresh may have consumed this token; sign in again");
            }
            // A different marker can remain after the new credential was committed.
            self.clear_marker()?;
        }
        if current.expires_at.saturating_sub(client::now()?) > 30 {
            return Ok(current);
        }
        let mut journal =
            private_create(&marker).map_err(|_| "could not create the OAuth refresh marker")?;
        journal
            .write_all(expected.as_bytes())
            .and_then(|()| journal.sync_all())
            .map_err(|_| "could not commit the OAuth refresh marker")?;
        self.sync_dir()?;
        let next = issuer.token(
            http,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &current.refresh),
            ],
            Some(&current),
        )?;
        self.persist(&next)?;
        self.clear_marker()?;
        Ok(next)
    }

    pub(crate) fn logout(&self, issuer: &Issuer, http: &Client) -> Result<()> {
        let _lock = self.lock(Instant::now() + Duration::from_secs(30))?;
        let current = self.read(issuer)?;
        let response = http
            .post(format!("{}/revoke", issuer.resource))
            .form(&[
                ("client_id", client::CLIENT_ID),
                ("token", &current.refresh),
            ])
            .send()
            .map_err(|_| "LMM revocation request failed")?;
        if !response.status().is_success() {
            return Err("LMM rejected revocation");
        }
        fs::remove_file(self.path("json")).map_err(|_| "could not remove local LMM credentials")?;
        self.clear_marker()?;
        self.sync_dir()
    }
}

fn private_create(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn open_private(path: &Path, write: bool) -> Result<File> {
    let metadata =
        fs::symlink_metadata(path).map_err(|_| "private LMM account file unavailable")?;
    if !metadata.is_file() || !private(&metadata) {
        return Err("LMM account file is not private or is a symbolic link");
    }
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .open(path)
        .map_err(|_| "could not open a private LMM account file")?;
    if !file
        .metadata()
        .is_ok_and(|meta| meta.is_file() && private(&meta))
    {
        return Err("LMM account file is not private");
    }
    Ok(file)
}

fn private(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}
