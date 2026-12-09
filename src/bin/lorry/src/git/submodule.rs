use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use gix::bstr::ByteSlice;
use gix::ignore::Search;

use crate::diagnostic::{Error, Result};
use crate::manifest::Manifest;
use crate::member_source::matches_patterns;

use super::materialize::gix_error;

pub(super) fn submodule_urls(tree: &gix::Tree<'_>) -> Result<BTreeMap<String, String>> {
    let entry = tree
        .lookup_entry_by_path(".gitmodules")
        .map_err(gix_error)?
        .filter(|entry| entry.mode().is_blob())
        .ok_or_else(|| Error::failure("Git submodules require a tracked .gitmodules file"))?;
    let blob = entry
        .object()
        .map_err(gix_error)?
        .try_into_blob()
        .map_err(gix_error)?;
    let modules = gix::submodule::File::from_bytes(&blob.data, None, &Default::default())
        .map_err(gix_error)?;
    let mut urls = BTreeMap::new();
    for name in modules.names() {
        let path = modules.path(name).map_err(gix_error)?;
        let path = path.to_str().map_err(gix_error)?;
        let url = modules
            .config()
            .raw_value_by("submodule", Some(name), "url")
            .map_err(gix_error)?;
        let url = url.to_str().map_err(gix_error)?;
        super::validate_git_url(url)?;
        if urls.insert(path.to_owned(), url.to_owned()).is_some() {
            return Err(Error::failure(format!(
                "duplicate Git submodule path `{path}`"
            )));
        }
    }
    Ok(urls)
}

// Use the owning package's source patterns before extracting potentially large
// test corpora from its submodule. A gitlink outside a package has no filter.
pub(super) fn package_files(
    source: &Path,
    module: &Path,
    selected: &BTreeSet<(String, String)>,
) -> Result<Option<impl Fn(&Path) -> bool>> {
    let mut rules = None;
    for parent in module.ancestors().skip(1) {
        let root = source.join(parent);
        if !root.join("Cargo.toml").try_exists()? {
            continue;
        }
        let document =
            crate::toml::Document::load(&root.join("Cargo.toml"), "Git submodule owner manifest")?;
        if document.root().contains_key("package") {
            let owner = Manifest::load_source_dependency(&root)?;
            if !selected.contains(&(owner.name, owner.version.original)) {
                return Ok(None);
            }
            let metadata = owner.metadata;
            let include = metadata.include.filter(|list| !list.is_empty());
            let positive = include.is_some();
            if let Some(patterns) = include.or(metadata.exclude) {
                let prefix = module.strip_prefix(parent).unwrap().to_owned();
                let search = Search::from_overrides(patterns, Default::default());
                rules = Some((
                    prefix,
                    search,
                    positive,
                    metadata.license_file,
                    metadata.readme,
                ));
            }
        }
        break;
    }
    Ok(Some(move |path: &Path| {
        rules
            .as_ref()
            .is_none_or(|(prefix, search, positive, license, readme)| {
                let relative = prefix.join(path);
                relative == Path::new(license)
                    || relative == Path::new(readme)
                    || matches!(path.to_str(), Some("LICENSE" | "NOTICE" | "COPYING"))
                    || matches_patterns(search, &relative, false) == *positive
            })
    }))
}
