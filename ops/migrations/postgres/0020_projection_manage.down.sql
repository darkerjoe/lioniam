DELETE FROM role_permissions
WHERE permission_id IN (
    SELECT id FROM permissions WHERE permission_key = 'iam.projection.manage'
);

DELETE FROM permissions WHERE permission_key = 'iam.projection.manage';
DELETE FROM resource_types WHERE app_id = '019b0000-0000-7000-8000-000000000001' AND key = 'projection';
