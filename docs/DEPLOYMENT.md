# Deploy to Google Cloud Run

Needs a Google Cloud project with billing on, and the [gcloud CLI](https://cloud.google.com/sdk/docs/install). Use a bash shell, such as Cloud Shell, in the project folder.

**1. Settings**

```bash
export PROJECT_ID=your-project-id
export REGION=us-central1
export BUCKET=$PROJECT_ID-encrypted-files
export SERVICE=cloud-encryption
export ACCOUNT=$SERVICE@$PROJECT_ID.iam.gserviceaccount.com

gcloud auth login
gcloud config set project $PROJECT_ID
gcloud services enable run.googleapis.com cloudbuild.googleapis.com \
  artifactregistry.googleapis.com secretmanager.googleapis.com storage.googleapis.com
```

**2. Private bucket**

```bash
gcloud storage buckets create gs://$BUCKET --location=$REGION \
  --uniform-bucket-level-access --public-access-prevention
```

**3. Master key in Secret Manager**

```bash
python3 -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode(), end='')" \
  | gcloud secrets create master-key --data-file=-
```

Do this once. Files encrypted with this key cannot be read with any other, so never delete it.

**4. A service account that can reach only the bucket and the key**

```bash
gcloud iam service-accounts create $SERVICE
gcloud storage buckets add-iam-policy-binding gs://$BUCKET \
  --member=serviceAccount:$ACCOUNT --role=roles/storage.objectUser
gcloud secrets add-iam-policy-binding master-key \
  --member=serviceAccount:$ACCOUNT --role=roles/secretmanager.secretAccessor
```

**5. Deploy**

```bash
gcloud run deploy $SERVICE --source . --region $REGION \
  --service-account $ACCOUNT \
  --set-env-vars STORAGE_BACKEND=gcs,GCS_BUCKET=$BUCKET \
  --set-secrets MASTER_KEY=master-key:1 \
  --use-http2 --memory 1Gi --concurrency 4 --max-instances 3 \
  --no-allow-unauthenticated
```

- `--use-http2` is required. Cloud Run refuses HTTP/1 requests over 32 MB, so uploads between 32 and 50 MB fail without it.
- `--concurrency 4` limits memory, because each request holds its whole file in memory.
- `--no-allow-unauthenticated` keeps the service private. The app has no login of its own, so a public deployment would let anyone list and download every file.

**6. Open it**

```bash
gcloud run services proxy $SERVICE --region $REGION --port 8080
```

Then open http://localhost:8080. This signs requests with your own Google account. To give other people access through a Google sign-in page, turn on [Identity-Aware Proxy](https://docs.cloud.google.com/run/docs/securing/identity-aware-proxy-cloud-run).

**Remove everything**

This permanently deletes the stored files and the key.

```bash
gcloud run services delete $SERVICE --region $REGION
gcloud storage rm --recursive gs://$BUCKET
gcloud secrets delete master-key
gcloud iam service-accounts delete $ACCOUNT
```
