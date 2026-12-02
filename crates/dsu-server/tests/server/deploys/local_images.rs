//! Deploy rows for the Docker engine's local images (docs/design.md section 3.5 step 4): on
//! `converged`, the images of the service's repository that the retention rule does not keep
//! are removed from the engine, never forced; an image a container uses is skipped.

use crate::harness::*;
use dsu_core::record::{Record, State};
use dsu_testkit::mint::Authority;
use dsu_testkit::registry::Mode;

use super::*;

/// Releases `a`, `b`, ... of `app`, one per label.
fn releases(labels: &'static [&'static str]) -> impl FnOnce(&Authority) -> Vec<Rel> {
    move |a| {
        labels
            .iter()
            .map(|label| Rel::new(a, "app", label))
            .collect()
    }
}

/// Deploys `rels` one after the other, each converging.
async fn converge_all(u: &Updater, rels: &[Rel]) -> Vec<Record> {
    let mut records = Vec::new();
    for rel in rels {
        let record = run(u, rel).await;
        assert_eq!(outcome(&record), (State::Converged, None), "{}", rel.file);
        records.push(record);
    }
    records
}

fn last_note(record: &Record) -> String {
    record
        .steps
        .last()
        .unwrap()
        .note
        .clone()
        .unwrap_or_default()
}

/// `<registry>/<repository>@<digest n>`.
fn reference(w: &World, repository: &str, n: u8) -> String {
    format!("{}/{repository}@{}", w.env.registry, digest(n))
}

#[tokio::test]
async fn a_seventh_converge_leaves_the_running_the_previous_and_the_last_three_local_images() {
    let (w, rels) = World::new(Mode::Normal, releases(&["a", "b", "c", "d", "e", "f", "g"])).await;
    let registry = w.env.registry.clone();
    // What the host holds before the first deploy: the image the service runs now (digest
    // 1), an old release the updater never pushed (9), another repository's image (2), a
    // repository whose name starts with the service's (3), a tag of the repository, an image
    // the repository and another repository both name (30 and 31), and a reference whose
    // digest does not parse.
    let running_before = reference(&w, "app", 1);
    let old = reference(&w, "app", 9);
    let web = reference(&w, "web", 2);
    let tools = reference(&w, "app-tools", 3);
    let tag = format!("{registry}/app:latest");
    let shared_app = reference(&w, "app", 30);
    let shared_web = reference(&w, "web", 31);
    let unparsed = format!("{registry}/app@sha256:not-a-digest");
    let docker = w.docker();
    docker.add_image(&[&running_before]);
    docker.add_image(&[&old]);
    docker.add_image(&[&web]);
    docker.add_image(&[&tools]);
    docker.add_image(&[&tag]);
    docker.add_image(&[&shared_app, &shared_web]);
    docker.add_image(&[&unparsed]);
    let u = w.updater().await;

    let records = converge_all(&u, &rels).await;

    // Running g, previous f, the last three besides them e, d, c; nothing of another
    // repository, no tag and no unparsed reference was touched.
    let mut expected: Vec<String> = rels[2..]
        .iter()
        .map(|rel| rel.reference(&registry))
        .chain([web, tools, tag, shared_web, unparsed])
        .collect();
    expected.sort();
    assert_eq!(docker.image_references(), expected);
    // The image named by two repositories lost only this repository's name.
    let shared = docker
        .images()
        .into_iter()
        .find(|i| i.repo_digests == [reference(&w, "web", 31)])
        .unwrap();
    assert!(shared.repo_tags.is_empty());
    // Never forced, and only references of the repository were asked for.
    let deletes = docker.image_deletes();
    assert!(!deletes.is_empty());
    for delete in &deletes {
        assert_eq!(delete.query, "", "{delete:?}");
        assert!(
            delete.name.starts_with(&format!("{registry}/app@")),
            "{delete:?}"
        );
    }
    // The first converge cleaned what the host held before (1 is Swarm's previous spec
    // then, so it stays until a later converge); the seventh removed b only.
    let heading = format!("local images of {registry}/app: ");
    let mut first_removed = [digest(9), digest(30)];
    first_removed.sort();
    assert!(
        last_note(&records[0]).contains(&format!(
            "{heading}removed {}, {}",
            first_removed[0], first_removed[1]
        )),
        "{}",
        last_note(&records[0])
    );
    assert!(
        last_note(&records[6]).ends_with(&format!("{heading}removed {}", rels[1].digest())),
        "{}",
        last_note(&records[6])
    );
}

#[tokio::test]
async fn a_local_image_a_stopped_container_uses_is_skipped_not_removed() {
    let (w, rels) = World::new(Mode::Normal, releases(&["a"])).await;
    let old = reference(&w, "app", 9);
    let gone = reference(&w, "app", 8);
    let docker = w.docker();
    docker.add_image(&[&old]);
    docker.add_image(&[&gone]);
    docker.add_stopped_container("c-stopped", &old);
    let u = w.updater().await;

    let record = run(&u, &rels[0]).await;

    assert_eq!(outcome(&record), (State::Converged, None));
    let references = docker.image_references();
    assert!(references.contains(&old), "{references:?}");
    assert!(!references.contains(&gone), "{references:?}");
    let asked: Vec<(String, String)> = docker
        .image_deletes()
        .into_iter()
        .map(|d| (d.name, d.query))
        .collect();
    let mut wanted = vec![(old.clone(), String::new()), (gone, String::new())];
    wanted.sort();
    assert_eq!(asked, wanted);
    let note = last_note(&record);
    assert!(note.contains(&format!("removed {}", digest(8))), "{note}");
    assert!(
        note.contains(&format!(
            "skipped, in use {} (conflict: unable to remove repository reference \"{old}\" (must force) - container c-stopped is using its referenced image",
            digest(9)
        )),
        "{note}"
    );
}

#[tokio::test]
async fn local_images_that_cannot_be_listed_or_removed_are_noted_and_the_deploy_converges() {
    let (w, rels) = World::new(Mode::Normal, releases(&["a", "b"])).await;
    let old = reference(&w, "app", 9);
    let docker = w.docker();
    docker.add_image(&[&old]);
    let u = w.updater().await;

    docker.set_images_status(500);
    let unlisted = run(&u, &rels[0]).await;
    assert_eq!(outcome(&unlisted), (State::Converged, None));
    let note = last_note(&unlisted);
    let heading = format!(
        "local images of {}/app: cannot be listed: docker request GET /images/json?filters=",
        w.env.registry
    );
    assert!(note.contains(&heading), "{note}");
    assert!(
        note.ends_with(" answered 500: images are not available"),
        "{note}"
    );
    assert!(docker.image_deletes().is_empty());

    docker.set_images_status(200);
    docker.set_image_delete_status(500);
    let unremoved = run(&u, &rels[1]).await;
    assert_eq!(outcome(&unremoved), (State::Converged, None));
    let note = last_note(&unremoved);
    assert!(
        note.contains(&format!("could not remove {} (docker request DELETE /images/{old} answered 500: the image store is not available)", digest(9))),
        "{note}"
    );
    assert!(docker.image_references().contains(&old));
}

#[tokio::test]
async fn local_images_are_left_alone_when_another_service_deploys_the_same_repository() {
    let (w, rels) = World::new(Mode::Normal, releases(&["a"])).await;
    // A second configured service whose images live in the same repository.
    let mut config = std::fs::read_to_string(&w.env.config_path).unwrap();
    config.push_str(&format!(
        r#"
[[service]]
name = "worker"
swarm_service = "worker_server"
repository = "app"
platform = "linux/amd64"
artifact_url = {{ owner = "example-org", repo = "worker" }}
artifact_name = "worker-*-linux-x86_64.image.tar"
signer = {{ repository = "example-org/worker", repository_id = "4", workflow = ".github/workflows/artifacts.yml", ref = "refs/heads/main", triggers = ["push"] }}
  [[service.caller]]
  repository = "example-org/worker"
  repository_id = "4"
  job_workflow_ref = "{DEPLOY_WORKFLOW}"
  ref = "refs/heads/main"
  environment = "production"
  runner_environment = "github-hosted"
"#
    ));
    std::fs::write(&w.env.config_path, config).unwrap();
    let old = reference(&w, "app", 9);
    let docker = w.docker();
    docker.add_image(&[&old]);
    let u = w.updater().await;

    let record = run(&u, &rels[0]).await;

    assert_eq!(outcome(&record), (State::Converged, None));
    assert!(docker.image_references().contains(&old));
    assert!(docker.image_deletes().is_empty());
    let note = last_note(&record);
    assert!(
        note.ends_with(&format!(
            "local images of {}/app: none removed, service worker deploys the same repository",
            w.env.registry
        )),
        "{note}"
    );
}
