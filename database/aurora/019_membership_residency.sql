-- Statewide membership is a self-report, not an inferred location or ID check.
-- Existing membership and application records are not deleted or reclassified.
BEGIN;
CREATE TABLE public.membership_residency (
 user_id uuid PRIMARY KEY REFERENCES public.app_users(id) ON DELETE CASCADE,
 california_resident boolean NOT NULL,
 reported_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.membership_residency ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.membership_residency FROM PUBLIC,cw_api;
GRANT SELECT ON public.membership_residency TO cw_api;
GRANT INSERT(user_id,california_resident) ON public.membership_residency TO cw_api;
GRANT UPDATE(california_resident) ON public.membership_residency TO cw_api;
CREATE POLICY membership_residency_read ON public.membership_residency FOR SELECT
 USING(user_id=app.current_user_id() OR app.has_role('director') OR app.has_role('manager') OR app.has_role('admin'));
CREATE POLICY membership_residency_owner_insert ON public.membership_residency FOR INSERT
 WITH CHECK(user_id=app.current_user_id());
CREATE POLICY membership_residency_owner_update ON public.membership_residency FOR UPDATE
 USING(user_id=app.current_user_id()) WITH CHECK(user_id=app.current_user_id());

CREATE FUNCTION app.stamp_membership_residency() RETURNS trigger
LANGUAGE plpgsql SET search_path='' AS $$
BEGIN NEW.reported_at=now(); RETURN NEW; END
$$;
CREATE TRIGGER stamp_membership_residency BEFORE UPDATE ON public.membership_residency
 FOR EACH ROW EXECUTE FUNCTION app.stamp_membership_residency();

-- Membership approval and role grant remain separate privileged workflows.
-- A concurrent declaration change cannot race past a membership acceptance.
CREATE FUNCTION app.require_california_application() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$
DECLARE resident boolean;
BEGIN
 IF NEW.status IN ('submitted','under_review','accepted') THEN
  IF TG_OP='INSERT' OR NEW.status IS DISTINCT FROM OLD.status OR NEW.applicant_id IS DISTINCT FROM OLD.applicant_id THEN
   SELECT california_resident INTO resident FROM public.membership_residency
    WHERE user_id=NEW.applicant_id FOR SHARE;
   IF resident IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION 'California residency self-report is required for membership applications and approval'
     USING ERRCODE='23514';
   END IF;
  END IF;
 END IF;
 RETURN NEW;
END
$$;
CREATE TRIGGER require_california_application BEFORE INSERT OR UPDATE ON public.membership_applications
 FOR EACH ROW EXECUTE FUNCTION app.require_california_application();
CREATE FUNCTION app.require_california_member_role() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path='' AS $$
DECLARE resident boolean;
BEGIN
 IF NEW.role='member' THEN
  IF TG_OP='INSERT' OR NEW.role IS DISTINCT FROM OLD.role OR NEW.user_id IS DISTINCT FROM OLD.user_id THEN
   SELECT california_resident INTO resident FROM public.membership_residency
    WHERE user_id=NEW.user_id FOR SHARE;
   IF resident IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION 'California residency self-report is required for a new membership role'
     USING ERRCODE='23514';
   END IF;
  END IF;
 END IF;
 RETURN NEW;
END
$$;
CREATE TRIGGER require_california_member_role BEFORE INSERT OR UPDATE ON public.member_roles
 FOR EACH ROW EXECUTE FUNCTION app.require_california_member_role();
REVOKE ALL ON FUNCTION app.stamp_membership_residency(),app.require_california_application(),app.require_california_member_role() FROM PUBLIC;

-- v6 account acceptance separates the optional formal-volunteer eligibility
-- declaration from membership. Prior immutable agreement receipts are retained.
ALTER TABLE public.user_agreements ADD COLUMN volunteer_eligibility_attested boolean NOT NULL DEFAULT false;
GRANT INSERT(volunteer_eligibility_attested) ON public.user_agreements TO cw_api;
COMMIT;
