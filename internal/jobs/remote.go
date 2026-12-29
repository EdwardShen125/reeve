package jobs

import "time"

// bucketRemoteJobs is the owner's record of which node runs a job this
// machine's proxy started elsewhere (PROTOCOL section 7, reeve.jobs.track
// and reeve.jobs.where): the job id as the key, {nodeId, target,
// trackedAt} as the record. The proxy's own memory of it is gone when it
// restarts, so the daemon is the record. A job this daemon runs itself is
// never written here — its record in the jobs bucket says so, and where
// reads that first. The bucket is made at open, with the four original
// ones, so Open and the upgrade handoff's OpenHandoff both have it before
// the first track, and a state.db from before this bucket gains it there.
// Nothing reconciles it: a tracked job's state is the other node's to
// tell, and a record outlives its job harmlessly.
var bucketRemoteJobs = []byte("remoteJobs")

// RemoteJob is a job this machine's proxy started on another node: the
// node that runs it (its id), the address the proxy reached that node at
// (the credential's url, for humans and the CLI; the proxy follows the job
// by the node's id and never by this), and when the proxy recorded it.
type RemoteJob struct {
	JobID     string    `json:"jobId"`
	NodeID    string    `json:"nodeId"`
	Target    string    `json:"target"`
	TrackedAt time.Time `json:"trackedAt"`
}

// PutRemoteJob inserts or replaces the record of a job id. A record
// without TrackedAt gets now, as a plan's createdAt does.
func (s *Store) PutRemoteJob(r RemoteJob) error {
	if r.TrackedAt.IsZero() {
		r.TrackedAt = s.now().UTC()
	}
	return s.put(bucketRemoteJobs, []byte(r.JobID), r)
}

// RemoteJob reads the record of a job; ok is false when the job was never
// tracked here.
func (s *Store) RemoteJob(id string) (RemoteJob, bool, error) {
	var r RemoteJob
	ok, err := s.get(bucketRemoteJobs, []byte(id), &r)
	return r, ok, err
}
