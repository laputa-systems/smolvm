use std::path::Path;

use smolvm_pack::assets::{add_template_root, find_existing_template, ENV_SMOLVM_TEMPLATE_ROOT};

struct RestoreTemplateRoot(Option<std::ffi::OsString>);

impl RestoreTemplateRoot {
    fn set(path: &Path) -> Self {
        let previous = std::env::var_os(ENV_SMOLVM_TEMPLATE_ROOT);
        std::env::set_var(ENV_SMOLVM_TEMPLATE_ROOT, path);
        Self(previous)
    }
}

impl Drop for RestoreTemplateRoot {
    fn drop(&mut self) {
        match self.0.take() {
            Some(previous) => std::env::set_var(ENV_SMOLVM_TEMPLATE_ROOT, previous),
            None => std::env::remove_var(ENV_SMOLVM_TEMPLATE_ROOT),
        }
    }
}

#[test]
fn selected_template_root_is_exclusive_and_fails_closed() {
    let selected = tempfile::tempdir().unwrap();
    let fallback = tempfile::tempdir().unwrap();
    let name = "storage-template.ext4";
    let fallback_template = fallback.path().join(name);
    std::fs::write(&fallback_template, b"fallback").unwrap();
    add_template_root(fallback.path().to_path_buf());

    let selected_root = selected.path().canonicalize().unwrap();
    let _root = RestoreTemplateRoot::set(&selected_root);
    let selected_template = selected_root.join(name);
    std::fs::write(&selected_template, b"selected").unwrap();
    assert_eq!(find_existing_template(name).unwrap(), Some(selected_template.clone()));

    std::fs::remove_file(&selected_template).unwrap();
    assert!(find_existing_template(name).is_err());

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&fallback_template, &selected_template).unwrap();
        assert!(find_existing_template(name).is_err());
        std::fs::remove_file(&selected_template).unwrap();

        let symlink = selected.path().join("linked-root");
        std::os::unix::fs::symlink(fallback.path(), &symlink).unwrap();
        std::env::set_var(ENV_SMOLVM_TEMPLATE_ROOT, symlink);
        assert!(find_existing_template(name).is_err());
    }
}
