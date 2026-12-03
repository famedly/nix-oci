package oci

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	v1 "github.com/opencontainers/image-spec/specs-go/v1"
)

// Appends attestations to an image according to the attestation
// storage spec:
// https://docs.docker.com/build/metadata/attestations/attestation-storage/
//
// The rough gist is a directory layout like this:
//
// - index.json    # The root index
// - blobs/sha256  # Image blob storage; contains everything referenced by the root index
//   - <hash>      # The real image index; contains references to image and the attestation manifests
//   - <hash>      # The attestation manifest; contains references to attestations
//   - <hash>xn    # The actual attestations as in-toto-wrapped documents
//
// What all these manifests look like is explained quite well in the
// documentation. I also recommend un-taring a built container and
// manually looking through it by following the references fron
// `index.json`, it's quite instructive.
func AddAttestations(
	outputDir string,
	input string,
	predicateType string,
	attestations []string,
	useOciArtifacts bool,
) error {
	blobDir := filepath.Join(outputDir, "blobs", "sha256")
	if err := os.MkdirAll(blobDir, dirMode); err != nil {
		return fmt.Errorf("create blob dir: %w", err)
	}

	manifests, err := combineInto(blobDir, []string{input})
	if err != nil {
		return err
	}

	index := Index{
		Versioned: Versioned{SchemaVersion: 2},
		MediaType: MediaTypeIndex,
		Manifests: manifests,
	}

	subject, err := getSubjectFromIndex(index)
	if err != nil {
		return err
	}

	var intotoSubjects []Descriptor
	for _, attestation := range attestations {
		attestation, err := writeAttestationBlob(blobDir, attestation, subject)
		if err != nil {
			return err
		}

		intotoSubjects = append(intotoSubjects, *attestation)
	}

	// Write a manifest for the given attestations
	attestationManifest := Manifest{
		Versioned: Versioned{SchemaVersion: 2},
		MediaType: MediaTypeManifest, // Looks wrong, but that's the spec
		ArtifactType: "application/vnd.docker.attestation.manifest.v1+json",
		Config: v1.DescriptorEmptyJSON,
		Layers: intotoSubjects,
		Subject: subject,
	}

	if !useOciArtifacts {
		// These contents are ignored by consumers, they only exist
		// for compatibility reasons. E.g. skopeo 1.22 fails to read
		// the `data` property and attempts to copy a nonexistent
		// blob. As such, this is completely dummy data.
		configSubject, err := writeJSONBlob(blobDir, MediaTypeConfig, Config{})
		if err != nil {
			return err
		}

		attestationManifest.Config = configSubject
	}

	attestationSubject, err := writeJSONBlob(blobDir, MediaTypeManifest, attestationManifest)
	if err != nil {
		return err
	}

	// Add additional metadata to the resulting subject object
	attestationSubject.Annotations = map[string]string{
		"vnd.docker.reference.digest": string(subject.Digest),
		"vnd.docker.reference.type": "attestation-manifest",
	}

	// The spec recommends setting this platform so that no runtime
	// accidentally attempts to execute the manifest
	dummyPlatform := v1.Platform{
		Architecture: "unknown",
		OS: "unknown",
	}
	attestationSubject.Platform = &dummyPlatform

	// Finally write a new image index that points to all the
	// resulting manifest files - even though attestations aren't
	// "images", they are stored in the same manifest index, with the
	// same MediaType - this spec is a little insane, but I didn't
	// write it, don't blame me.
	manifests = make([]v1.Descriptor, len(index.Manifests))
	copy(manifests, index.Manifests)
	manifests = append(manifests, attestationSubject)

	// The spec dictates that this index *should* be the root
	// manifest, but in practice nothing seems to implement it that
	// way. Rather, an additional level of indirection is added, and
	// the root index points to this index.
	//
	// Yes, in addition to being kind of a little bit insane, nothing
	// seems to follow the documented spec, either.
	indexManifest, err := writeJSONBlob(blobDir, MediaTypeIndex, Index{
		Versioned: Versioned{SchemaVersion: 2},
		MediaType: MediaTypeIndex,
		Manifests: manifests,
	})
	if err != nil {
		return fmt.Errorf("write image manifest: %w", err)
	}

	if err := writeIndex(outputDir, indexManifest); err != nil {
		return fmt.Errorf("write image index: %w", err)
	}

	return writeLayoutMarker(outputDir)
}

func writeAttestationBlob(blobDir string, attestation string, subject *Descriptor) (d *Descriptor, err error) {
	var predicate map[string]any
	if err := readJSONFile(attestation, &predicate); err != nil {
		return nil, fmt.Errorf("attestation must be a correctly encoded JSON file")
	}

	intoto := attestationToInToTo(predicate, *subject)

	// Write the intoto file to a blob
	intotoSubject, err := writeJSONBlob(blobDir, "application/vnd.in-toto+json", intoto)
	if err != nil {
		return nil, err
	}

	return &intotoSubject, nil
}

func getSubjectFromIndex(index Index) (d *Descriptor, err error) {
	// Get the subset of descriptors that aren't attestations
	subjectDescriptors := slices.DeleteFunc(
		append([]Descriptor{}, index.Manifests...),
		func(manifest Descriptor) bool {
			descriptorType := manifest.Annotations["vnd.docker.reference.type"]
			return descriptorType == "attestation-manifest"
		},
	)

	if len(subjectDescriptors) != 1 {
		return nil, fmt.Errorf("must contain exactly one non-attestation index")
	}

	return &subjectDescriptors[0], nil
}

func attestationToInToTo(attestation map[string]any, subject Descriptor) map[string]any {
	d := string(subject.Digest)
	digest := strings.Split(d, ":")

	return map[string]any{
		"_type": "https://in-toto.io/Statement/v1",
		"predicateType": "https://spdx.dev/Document",
		"subject": []map[string]any{{
			"name": "_",
			"digest": map[string]any{
				digest[0]: digest[1],
			},
		}},
		"predicate": attestation,
	}
}
