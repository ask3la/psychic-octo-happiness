CREATE TABLE resource_notes (
    resource_id INTEGER PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
    note TEXT NOT NULL CHECK (length(note) <= 500)
);
SELEC id FROM resources;
