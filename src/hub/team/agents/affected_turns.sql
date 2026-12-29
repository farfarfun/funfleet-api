-- ?1 is the transitive closure of changed [kind,id] pairs in space ?2.
-- The initiating memory (?3) may already have been purged by the expiry sweep.
WITH changed(kind,id) AS (
    SELECT value->>0,value->>1 FROM json_each(?1)
), messages AS (
    SELECT m.id,m.room,m.topic,m.seq,m.origin,m.client_key FROM im_messages m
    JOIN changed x ON x.kind='message' AND x.id=m.id
), notes AS (
    SELECT f.id,f.scope,f.target,f.room,f.author,f.agent,f.kind,f.source,g.owner,g.builtin
    FROM team_memories f JOIN changed x ON x.kind='memory' AND x.id=f.id
    JOIN team_assets g ON g.id=f.agent WHERE f.space=?2 AND f.kind!='skill'
    AND (f.status='active' OR (f.status='forgotten' AND f.id=?3))
), live AS (
    SELECT d.id,d.room,d.status,d.generation,d.topic,d.trigger_id,d.initiator,d.mode,
        d.calls,d.max_calls,c.project,c.kind AS room_kind,m.seq AS cutoff,m.reply_to,
        CASE WHEN json_valid(d.plan) THEN d.plan END AS steps
    FROM im_discussions d JOIN im_rooms c ON c.id=d.room AND c.space=?2
    LEFT JOIN im_messages m ON m.id=d.trigger_id AND m.room=d.room
    WHERE d.status IN ('queued','running')
), turns AS (
    SELECT t.id,t.discussion,t.status,
        CASE WHEN json_valid(t.sources) THEN t.sources END AS sources,
        CASE WHEN json_valid(t.memories) THEN t.memories END AS memories
    FROM im_turns t JOIN live d ON d.id=t.discussion
), pending AS (
    -- calls counts the upload in progress. Only later speakers can acquire
    -- new references. Until a host's proposal is sealed, consider every
    -- Agent in the room as a possible next speaker, including the host.
    SELECT d.id,json_extract(d.steps,s.fullkey||'.agent') AS agent
    FROM live d,json_each(d.steps) s WHERE s.key>=d.calls AND s.key<d.max_calls
    UNION
    SELECT d.id,m.member FROM live d JOIN im_members m ON m.room=d.room
    WHERE d.mode='host' AND json_array_length(d.steps)=1 AND d.max_calls>1
        AND m.active AND m.kind='agent'
), relevant_notes AS (
    SELECT d.id,f.agent FROM live d JOIN notes f ON f.room IS NULL OR f.room=d.room
    WHERE (f.scope='group' AND f.target=d.room)
       OR (f.scope='project' AND f.target=d.project)
       OR (f.scope='session' AND d.room_kind='direct' AND f.target=d.room AND f.author=d.initiator)
       OR (f.scope='user' AND d.room_kind='direct' AND f.target=d.initiator)
       OR (f.scope='self' AND (d.room_kind='direct' OR (f.kind='experience' AND f.source IS NULL))
           AND (f.owner=d.initiator OR (f.builtin AND EXISTS (
               SELECT 1 FROM space_members s WHERE s.space=?2 AND s.user=d.initiator
               AND s.role IN ('admin','owner')))))
), uncertain AS (
    -- An incomplete journal cannot establish independence. Stop the whole
    -- affected room in that case. Membership and policy changes always use
    -- their separate room-wide invalidation, regardless of this query.
    SELECT d.room FROM live d
    WHERE (d.room IN (SELECT room FROM messages) OR d.id IN (SELECT id FROM relevant_notes))
      AND (d.cutoff IS NULL OR json_type(d.steps) IS NOT 'array'
        OR d.calls>json_array_length(d.steps) OR json_array_length(d.steps)=0
        OR (SELECT count(*) FROM turns t WHERE t.discussion=d.id)<>d.calls
        OR (SELECT count(*) FROM turns t WHERE t.discussion=d.id AND t.status='running')<>(d.status='running')
        OR EXISTS (SELECT 1 FROM json_each(d.steps) s
            WHERE json_type(d.steps,s.fullkey||'.agent') IS NOT 'text')
        OR EXISTS (SELECT 1 FROM turns t WHERE t.discussion=d.id
            AND (json_type(t.sources) IS NOT 'array' OR json_type(t.memories) IS NOT 'array'
                OR json_array_length(t.sources)=0
                OR EXISTS (SELECT 1 FROM json_each(t.sources) s WHERE s.type!='text')
                OR EXISTS (SELECT 1 FROM json_each(t.memories) f
                    WHERE json_type(t.memories,f.fullkey||'.id') IS NOT 'text'))))
), affected AS (
    SELECT id FROM live WHERE room IN (SELECT room FROM uncertain)
    UNION SELECT d.id FROM live d JOIN messages m ON m.room=d.room
        WHERE m.id=d.trigger_id OR m.id=d.reply_to
            OR (m.topic=d.topic AND m.seq<d.cutoff AND d.id IN (SELECT id FROM pending))
    UNION SELECT d.id FROM live d JOIN im_discussion_inputs i
        ON i.discussion=d.id AND i.generation=d.generation JOIN messages m ON m.id=i.message
    UNION SELECT t.discussion FROM turns t JOIN messages m
        ON m.origin='discussion' AND m.client_key=t.id
    UNION SELECT t.discussion FROM turns t,json_each(t.sources) s
        JOIN changed x ON x.kind='message' AND x.id=s.value
    UNION SELECT t.discussion FROM turns t,json_each(t.memories) f
        JOIN changed x ON x.kind='memory' AND x.id=json_extract(t.memories,f.fullkey||'.id')
    UNION SELECT p.id FROM pending p JOIN relevant_notes n ON n.id=p.id AND n.agent=p.agent
)
UPDATE im_discussions
SET status=CASE WHEN status='running' THEN 'stopping' ELSE 'cancelled' END,
    generation=generation+1,reason=?4,preview=NULL
WHERE id IN (SELECT id FROM affected)
RETURNING room
