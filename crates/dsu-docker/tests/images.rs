//! The client's image calls against the fake Docker API (listing a repository's local images,
//! removing one reference, never forced) and against a raw socket that answers badly.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed unwrap is a failed test"
)]

use std::path::Path;

use dsu_core::ids::{DeployId, Digest};
use dsu_docker::{DockerClient, DockerError, ImageView};
use dsu_testkit::docker::{FakeDocker, FakeService, Outcome, RecordedImageDelete, UpdateScript};
use jiff::Timestamp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

const REPO: &str = "registry:5000/example-org/app";

fn reference(n: u8) -> String {
    format!("{REPO}@{}", Digest::from_sha256([n; 32]))
}

struct Env {
    _dir: tempfile::TempDir,
    fake: FakeDocker,
    client: DockerClient,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let now: Timestamp = "2026-10-01T00:00:00Z".parse().unwrap();
    let fake = FakeDocker::start(dir.path(), now).await;
    fake.add_service(FakeService::new("svc1", "app_server", &reference(1)));
    let client = DockerClient::new(fake.socket());
    Env {
        _dir: dir,
        fake,
        client,
    }
}

/// A socket that answers every request with `status` and `body` and closes the connection.
async fn raw_server(dir: &Path, status: u16, body: &str) -> DockerClient {
    let socket = dir.join("raw.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let response = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let response = response.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    DockerClient::new(socket)
}

fn digests(images: &[ImageView]) -> Vec<Vec<String>> {
    images.iter().map(|i| i.repo_digests.clone()).collect()
}

#[tokio::test]
async fn images_lists_only_the_images_a_reference_of_the_repository_names() {
    let env = env().await;
    let fake = &env.fake;
    let one = fake.add_image(&[&reference(1)]);
    let tag = fake.add_image(&[&format!("{REPO}:latest")]);
    fake.add_image(&[&format!("{REPO}-tools@{}", Digest::from_sha256([3; 32]))]);
    fake.add_image(&["registry:5000/example-org/web:1.0"]);
    let both = fake.add_image(&[&reference(4), "registry:5000/example-org/web@sha256:44"]);
    fake.add_image(&["localhost:5000/app", "plain"]);

    let listed = env.client.images(REPO).await.unwrap();

    assert_eq!(
        listed.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
        [one.as_str(), tag.as_str(), both.as_str()]
    );
    assert_eq!(
        digests(&listed),
        [
            vec![reference(1)],
            vec![],
            vec![
                reference(4),
                "registry:5000/example-org/web@sha256:44".to_owned()
            ],
        ]
    );
    // A name with a registry port and no tag, and a bare name, are names of their own.
    let port = env.client.images("localhost:5000/app").await.unwrap();
    let bare = env.client.images("plain").await.unwrap();
    assert_eq!((port.len(), bare.len()), (1, 1));
    assert!(env.client.images("nothing").await.unwrap().is_empty());
}

#[tokio::test]
async fn remove_image_removes_the_reference_and_the_image_with_its_last_one() {
    let env = env().await;
    let fake = &env.fake;
    fake.add_image(&[&reference(2)]);
    let shared = "registry:5000/example-org/web@sha256:55";
    fake.add_image(&[&reference(5), shared, "registry:5000/example-org/web:5"]);

    env.client.remove_image(&reference(2)).await.unwrap();
    env.client.remove_image(&reference(5)).await.unwrap();

    // The image another repository also names stays, with that repository's references.
    let images = fake.images();
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].repo_digests, [shared]);
    assert_eq!(images[0].repo_tags, ["registry:5000/example-org/web:5"]);
    // Sent as the command line sends it, and never forced.
    assert_eq!(
        fake.image_deletes(),
        [
            RecordedImageDelete {
                name: reference(2),
                query: String::new()
            },
            RecordedImageDelete {
                name: reference(5),
                query: String::new()
            },
        ]
    );
    // The tag can go too, and then the image is gone.
    env.client
        .remove_image("registry:5000/example-org/web:5")
        .await
        .unwrap();
    env.client.remove_image(shared).await.unwrap();
    assert!(fake.images().is_empty());
}

#[tokio::test]
async fn an_image_a_container_uses_is_in_use_only_while_the_reference_is_its_last() {
    let env = env().await;
    let fake = &env.fake;
    let id = fake.add_image(&[&reference(6), &reference(7)]);
    fake.add_stopped_container("c1", &reference(6));
    assert_eq!(
        env.client.images(REPO).await.unwrap(),
        [ImageView {
            id: id.clone(),
            repo_digests: vec![reference(6), reference(7)],
        }]
    );

    // Another reference still names the image: the engine only untags.
    env.client.remove_image(&reference(6)).await.unwrap();
    let err = env.client.remove_image(&reference(7)).await.unwrap_err();

    let expected = format!(
        "conflict: unable to remove repository reference \"{}\" (must force) - container c1 is using its referenced image {id}",
        reference(7)
    );
    assert!(
        matches!(&err, DockerError::ImageInUse { reference: r, message } if *r == reference(7) && *message == expected),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        format!("docker image {} is in use: {expected}", reference(7))
    );
    assert_eq!(fake.images()[0].repo_digests, [reference(7)]);
}

#[tokio::test]
async fn a_missing_image_and_a_failing_image_store_are_unexpected() {
    let env = env().await;
    let err = env.client.remove_image(&reference(8)).await.unwrap_err();
    let request = format!("DELETE /images/{}", reference(8));
    assert!(
        matches!(&err, DockerError::Unexpected { request: r, status: 404, message } if *r == request && *message == format!("No such image: {}", reference(8))),
        "{err}"
    );

    env.fake.add_image(&[&reference(9)]);
    env.fake.set_image_delete_status(500);
    let err = env.client.remove_image(&reference(9)).await.unwrap_err();
    assert!(
        matches!(&err, DockerError::Unexpected { status: 500, message, .. } if message == "the image store is not available"),
        "{err}"
    );
    assert_eq!(env.fake.images().len(), 1);

    env.fake.set_images_status(503);
    let err = env.client.images(REPO).await.unwrap_err();
    assert!(
        matches!(&err, DockerError::Unexpected { request, status: 503, .. } if request.starts_with("GET /images/json?filters=%7B%22reference%22")),
        "{err}"
    );
}

#[tokio::test]
async fn a_reference_with_characters_outside_a_name_is_percent_encoded() {
    let env = env().await;
    let err = env.client.remove_image("odd name#1").await.unwrap_err();
    assert!(
        matches!(&err, DockerError::Unexpected { request, status: 404, .. } if request == "DELETE /images/odd%20name%231"),
        "{err}"
    );
    assert_eq!(env.fake.image_deletes()[0].name, "odd name#1");
}

#[tokio::test]
async fn null_repo_digests_are_none_and_an_answer_that_is_not_a_list_is_a_decode_error() {
    let dir = tempfile::tempdir().unwrap();
    let null = raw_server(
        dir.path(),
        200,
        r#"[{"Id":"sha256:ab","RepoDigests":null}]"#,
    )
    .await;
    assert_eq!(
        null.images(REPO).await.unwrap(),
        [ImageView {
            id: "sha256:ab".to_owned(),
            repo_digests: Vec::new(),
        }]
    );

    let dir = tempfile::tempdir().unwrap();
    let junk = raw_server(dir.path(), 200, "{}").await;
    assert!(matches!(
        junk.images(REPO).await.unwrap_err(),
        DockerError::Decode { what: "images", .. }
    ));
}

#[tokio::test]
async fn a_settled_update_pulls_its_image_once() {
    let env = env().await;
    env.fake.set_script(UpdateScript::new(Outcome::Converges));
    // The second update's image is on the host already.
    env.fake.add_image(&[&reference(11)]);
    for n in [10, 11] {
        let view = env.client.inspect_service("app_server").await.unwrap();
        let digest = Digest::from_sha256([n; 32]);
        env.client
            .update_service(
                &view,
                &reference(n),
                &DeployId::from_random([n; 16]),
                &digest,
            )
            .await
            .unwrap();
        env.client.inspect_service("app_server").await.unwrap();
    }
    assert_eq!(env.fake.image_references(), [reference(10), reference(11)]);
}
