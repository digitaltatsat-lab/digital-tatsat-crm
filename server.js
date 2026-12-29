
  verifyAdmin,
  async (req, res) => {
    res.set("Cache-Control", "no-store");

    try {
      const { data, error } = await req.supabase
        .from("crm_employee_profiles")
        .select(
          "id,employee_code,full_name,department"
        )
        .eq("is_active", true)
        .order("employee_code");

      if (error) throw error;

      return res.json({
        success: true,
        employees: data || []
      });

    } catch (error) {
      console.error(
        "Employee directory:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Unable to load employees."
      });
    }
  }
);

// =====================================
// GET ALL LEADS - ADMIN ONLY
// =====================================

app.get(
  "/api/leads",
  verifyAdmin,
  async (req, res) => {
    res.set("Cache-Control", "no-store");

    try {
      const all = [];
      const pageSize = 500;

      for (
        let start = 0;
        start < 10000;
        start += pageSize
      ) {
        const { data, error } =
          await req.supabase
            .from(LEADS_TABLE)
            .select(LEAD_FIELDS)
            .order("id", {
              ascending: false
            })
            .range(
              start,
              start + pageSize - 1
            );

        if (error) throw error;

        all.push(...data);

        if (data.length < pageSize) break;
      }

      return res.json({
        success: true,
        count: all.length,
        leads: all
      });

    } catch (error) {
      console.error(
        "Fetch leads:",
        error.message
      );

      return res.status(500).json({
        error: "Unable to load leads."
      });
    }
  }
);

// =====================================
// ADD LEAD - ADMIN ONLY
// =====================================


async function dtRoster(db) {
  const {data,error}=await db.rpc('dt_lead_employee_options');
  if(error || !Array.isArray(data)) throw Error('Employee directory unavailable');
  return data;
}
function dtAssign(value, roster) {
  const key=cleanText(value,254).toLowerCase();
  if(!key || key==='unassigned' || key==='admin')
    return {assigned_employee_id:null,assigned_to:key==='admin'?'Admin':null};
  const matches=roster.filter(e=>e.email.toLowerCase()===key || e.id===key);
  if(matches.length!==1) throw Error('Invalid assignee. Use a verified employee email.');
  const emp=matches[0];
  return {assigned_employee_id:emp.id,assigned_to:emp.label.slice(0,150)};
}
app.get('/api/admin/lead-employees',verifyAdmin,async(req,res)=>{
  res.set('Cache-Control','no-store');
  try {return res.json({employees:await dtRoster(req.supabase)});}
  catch {return res.status(503).json({error:'Employee list unavailable. Check assign.sql.'});}
});

app.post(
  "/api/leads",
  verifyAdmin,
  async (req, res) => {
    try {
      const lead = normalizeLead(req.body);
      Object.assign(lead,dtAssign(lead.assigned_to,lead.assigned_to ? await dtRoster(req.supabase) : []));

      const duplicate = await findDuplicate(
        req.supabase,
        lead
      );

      if (duplicate) {
        return res.status(409).json({
          error:
            "Phone or email already exists.",
          duplicate_id: duplicate.id
        });
      }

      const { data, error } =
        await req.supabase
          .from(LEADS_TABLE)
          .insert(lead)
          .select(LEAD_FIELDS)
          .single();

      if (error) throw error;

      return res.status(201).json({
        success: true,
        lead: data
      });

    } catch (error) {
      console.error(
        "Add lead:",
        error.message
      );

      const validation =
        /^(Invalid|Company, owner|Employee directory|Customer name|Phone number|Text exceeds)/
          .test(error.message);

      return res.status(
        validation ? 400 : 500
      ).json({
        error: validation
          ? error.message
          : "Unable to add lead."
      });
    }
  }
);

// =====================================
// UPDATE LEAD - ADMIN ONLY
// =====================================


// Only update open, previously unassigned rows. Recheck eligibility at write time.
app.post('/api/admin/bulk-assign',verifyAdmin,async(req,res)=>{
  const {ids,employees}=req.body||{};
  if(!Array.isArray(ids)||!ids.length||ids.length>10000||
     ids.some(x=>typeof x!=='string'||!/^\d{1,19}$/.test(x))||
     new Set(ids).size!==ids.length||!Array.isArray(employees)||!employees.length||
     new Set(employees).size!==employees.length)
    return res.status(400).json({error:'Invalid selection'});
  let saved=0;
  try{
    const roster=await dtRoster(req.supabase);
    if(employees.some(id=>!roster.some(e=>e.id===id)))
      return res.status(409).json({error:'Employee list changed. Refresh and retry.'});
    const groups=employees.map(()=>[]);
    ids.forEach((id,i)=>groups[i%groups.length].push(id));
    for(let i=0;i<groups.length;i++){
      const update=dtAssign(employees[i],roster);
      for(let j=0;j<groups[i].length;j+=80){
        const {data,error}=await req.supabase.from(LEADS_TABLE)
          .update(update).in('id',groups[i].slice(j,j+80))
          .is('assigned_employee_id',null)
          .or('assigned_to.is.null,assigned_to.eq."",assigned_to.ilike.Unassigned')
          .or('status.is.null,status.eq."",status.ilike.New,status.ilike.In Progress,status.ilike.Follow-up')
          .select('id');
        if(error)throw error;
        saved+=data.length;
      }
    }
    return res.json({saved,skipped:ids.length-saved});
  }catch(err){
    return res.status(500).json({error:'Stopped. Confirmed updates: '+saved+'. Refresh before retrying.'});
  }
});

app.patch(
  "/api/leads/:id",
  verifyAdmin,
  async (req, res) => {
    try {
      const id = String(req.params.id);

      if (!/^\d+$/.test(id)) {
        return res.status(400).json({
          error: "Invalid lead ID."
        });
      }

      const { data: existing, error: findError } =
        await req.supabase
          .from(LEADS_TABLE)
          .select(LEAD_FIELDS)
          .eq("id", id)
          .maybeSingle();

      if (findError) throw findError;

      if (!existing) {
        return res.status(404).json({
          error: "Lead not found."
        });
      }

const allowed = [
  "name", "phone", "email",
  "company", "location", "owner_name", "alternative_number", "assigned_to",
  "status", "lead_source",
  "form_name",
  "next_follow_up"
];

      const submitted = req.body;

      if (
        !submitted ||
        typeof submitted !== "object" ||
        Array.isArray(submitted)
      ) {
        return res.status(400).json({
          error: "Invalid update information."
        });
      }

      const changes = {};

      for (const key of allowed) {
        if (
          Object.prototype.hasOwnProperty.call(
            submitted, key
          )
        ) {
          changes[key] = submitted[key];
        }
      }

      if (!Object.keys(changes).length) {
        return res.status(400).json({
          error: "No editable fields provided."
        });
      }

      const normalized = normalizeLead({
        ...existing,
        ...changes
      });

      const update = {};

      for (const key of Object.keys(changes)) {
        update[key] = normalized[key];
      }
      if (Object.prototype.hasOwnProperty.call(changes,'assigned_to')) {
        Object.assign(update,dtAssign(changes.assigned_to,await dtRoster(req.supabase)));
      }

      const { data, error } =
        await req.supabase
          .from(LEADS_TABLE)
          .update(update)
          .eq("id", id)
          .select(LEAD_FIELDS)
          .single();

      if (error) throw error;

      return res.json({
        success: true,
        message:
          "Lead updated successfully.",
        lead: data
      });

    } catch (error) {
      console.error(
        "Update lead:",
        error.message
      );

      const validation =
        /^(Invalid|Company, owner|Employee directory|Customer name|Phone number|Text exceeds)/
          .test(error.message);

      return res.status(
        validation ? 400 : 500
      ).json({
        error: validation
          ? error.message
          : "Unable to update lead."
      });
    }
  }
);

// =====================================
// CSV IMPORT - ADMIN ONLY
// =====================================

app.post(
  "/api/leads/import",
  verifyAdmin,
  async (req, res) => {
    const incoming = req.body?.leads;

    if (
      !Array.isArray(incoming) ||
      incoming.length === 0 ||
      incoming.length > 100
    ) {
      return res.status(400).json({
        error: "Import between 1 and 100 leads."
      });
    }

    const result = {
      success: true,
      imported: 0,
      duplicates: 0,
      invalid: 0,
      failed: 0,
      details: []
    };

    let roster=[];
    if(incoming.some(row=>row?.assigned_to)){
      try {roster=await dtRoster(req.supabase);}
      catch {return res.status(503).json({error:'Employee list unavailable. Check assign.sql.'});}
    }
    const seenPhones = new Set();
    const seenEmails = new Set();

    for (
      let index = 0;
      index < incoming.length;
      index++
    ) {
      const rowNumber = index + 1;
      let lead;

      try {
        lead = normalizeLead(incoming[index]);
        Object.assign(lead,dtAssign(lead.assigned_to,roster));
      } catch (error) {
        result.invalid++;

        result.details.push({
          row: rowNumber,
          status: "invalid",
          reason: error.message
        });

        continue;
      }

      if (
        (lead.phone &&
          seenPhones.has(lead.phone)) ||
        (lead.email &&
          seenEmails.has(lead.email))
      ) {
        result.duplicates++;

        result.details.push({
          row: rowNumber,
          status: "duplicate_in_file"
        });

        continue;
      }

      if (lead.phone) {
        seenPhones.add(lead.phone);
      }

      if (lead.email) {
        seenEmails.add(lead.email);
      }

      try {
        const duplicate = await findDuplicate(
          req.supabase,
          lead
        );

        if (duplicate) {
          result.duplicates++;

          result.details.push({
            row: rowNumber,
            status: "duplicate_in_crm"
          });

          continue;
        }

        const { error } =
          await req.supabase
            .from(LEADS_TABLE)
            .insert(lead);

        if (error) throw error;

        result.imported++;

      } catch (error) {
        console.error(
          "Import row:",
          rowNumber,
          error.message
        );

        result.failed++;

        result.details.push({
          row: rowNumber,
          status: "failed"
        });
      }
    }

    return res.json(result);
  }
);

// =====================================
// CLIENTS API - ADMIN ONLY
// =====================================

app.get(
  "/api/clients",
  verifyAdmin,
  async (req, res) => {
    try {
      const { data, error } =
        await req.supabase
          .from("crm_clients")
          .select("id,name,client_type")
          .order("name");

      if (error) throw error;

      return res.json({
        success: true,
        clients: data
      });

    } catch (error) {
      console.error(
        "Client API:",
        error.message
      );

      return res.status(500).json({
        error: "Unable to load clients."
      });
    }
  }
);

// =====================================
// HEALTH CHECK
// =====================================

app.get("/health", (req, res) => {
  return res.json({
    status: "ok",
    application: "Digital TATSAT CRM",
    version: "4.0-login"
  });
});

// =====================================
// DATABASE HEALTH - ADMIN ONLY
// =====================================

app.get(
  "/db-health",
  verifyAdmin,
  async (req, res) => {
    try {
      const { error } =
        await req.supabase
          .from(LEADS_TABLE)
          .select("id")
          .limit(1);

      if (error) throw error;

      return res.json({
        database: "connected",
        lead_access: "verified"
      });

    } catch (error) {
      console.error(
        "DB health:",
        error.message
      );

      return res.status(503).json({
        database:
          "connection_or_permission_error"
      });
    }
  }
);
 // =====================================
 // EMPLOYEE ASSIGNED LEADS API
 // =====================================

 // =====================================
 // EMPLOYEE AUTHENTICATION TEST
 // TEMPORARY - REMOVE AFTER TESTING
 // =====================================

app.get(
  "/api/employee/auth-check",
  verifyEmployee,
  (req, res) => {
    res.set("Cache-Control", "no-store");

    return res.json({
      success: true,
      message: "Employee authentication verified"
    });
  }
);

// =====================================
// EMPLOYEE ASSIGNED LEADS API
// DIGITAL TATSAT CRM V4
// =====================================

app.get(
  "/api/employee/assigned-leads",
  verifyEmployee,
  async (req, res) => {
    res.set("Cache-Control", "no-store");

    try {
      const employeeId = req.crmUser.id;

      const { data, error } = await req.supabase
        .from(LEADS_TABLE)
        .select(
          "id,name,company,location,owner_name,phone,alternative_number,email,status,next_follow_up,assigned_employee_id"
        )
        .eq("assigned_employee_id", employeeId)
        .order("id", { ascending: false })
        .limit(500);

      if (error) {
        console.error(
          "Assigned leads database error:",
          error.message
        );

        throw error;
      }

      return res.status(200).json({
        success: true,
        count: data.length,
        leads: data
      });

    } catch (error) {
      console.error(
        "Employee assigned leads:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error: "Unable to load assigned leads."
      });
    }
  }
);

 // ==========================================
 // DIGITAL TATSAT CRM V4 - EMPLOYEE CALL LOG
 // ==========================================

app.post("/api/employee/call-logs", verifyEmployee, async (req, res) => {
  try {
    const {
      lead_id,
      call_status,
      disposition,
      service_category,
      service_product,
      remarks,
      next_follow_up,
      follow_up_time
    } = req.body || {};

    const leadId = Number(lead_id);
    const employeeId = req.crmUser.id;

    if (!Number.isSafeInteger(leadId) || leadId <= 0) {
      return res.status(400).json({
        success: false,
        error: "Valid lead ID is required."
      });
    }

    const connectedReasons = [
      "Interested",
      "Not Interested",
      "Partially Interested",
      "Follow-up Required",
      "Call Back Requested",
      "Payment Pending",
      "Converted",
      "Not Qualified"
    ];

    const notConnectedReasons = [
      "RNR",
      "Busy",
      "Switched Off",
      "Not Reachable",
      "Wrong Number"
    ];

    if (!["Connected", "Not Connected"].includes(call_status)) {
      return res.status(400).json({
        success: false,
        error: "Invalid call status."
      });
    }

    const validReasons = call_status === "Connected"
      ? connectedReasons
      : notConnectedReasons;

    if (!validReasons.includes(disposition)) {
      return res.status(400).json({
        success: false,
        error: "Invalid call disposition."
      });
    }

    const products = {
      "Google Business Profile (GMB)": [
        "Google Listing",
        "GMB Permanently / Temporarily Closed",
        "GMB Website Integration",
        "Google Optimisation"
      ],
      "Website Development": [
        "E-Commerce Website",
        "Informative Website"
      ],
      "App Development": [
        "Android App",
        "iOS App"
      ],
      "Software": [
        "Lead Management System",
        "Workflow Management System",
        "Inventory Management System"
      ],
      "Web App": [
        "Web App Development"
      ],
      "Social Media Management & Marketing": [
        "Social Media Management",
        "Social Media Marketing"
      ],
      "Others": [
        "Other / Custom Requirement"
      ]
    };

    let category = null;
    let product = null;

    if (call_status === "Connected") {
      if (!Object.prototype.hasOwnProperty.call(products, service_category)) {
        return res.status(400).json({
          success: false,
          error: "Select a valid service category."
        });
      }

      if (service_category === "Others") {
        if (typeof service_product !== "string" ||
            !service_product.trim() ||
            service_product.length > 150) {
          return res.status(400).json({
            success: false,
            error: "Enter a valid custom requirement."
          });
        }
        product = service_product.trim();
      } else {
        if (!products[service_category].includes(service_product)) {
          return res.status(400).json({
            success: false,
            error: "Select a valid service product."
          });
        }
        product = service_product;
      }

      category = service_category;
    }

    if (remarks != null &&
        (typeof remarks !== "string" || remarks.length > 2000)) {
      return res.status(400).json({
        success: false,
        error: "Remarks must be under 2000 characters."
      });
    }

    const followUpDate = next_follow_up || null;
    const followUpTime = follow_up_time || null;

    if ((followUpDate && !followUpTime) ||
        (!followUpDate && followUpTime)) {
      return res.status(400).json({
        success: false,
        error: "Provide both follow-up date and time."
      });
    }

    if (followUpDate) {
      if (typeof followUpDate !== "string" ||
          !/^\d{4}-\d{2}-\d{2}$/.test(followUpDate)) {
        return res.status(400).json({
          success: false,
          error: "Invalid follow-up date."
        });
      }

      const date = new Date(followUpDate + "T00:00:00Z");

      if (Number.isNaN(date.getTime()) ||
          date.toISOString().slice(0, 10) !== followUpDate) {
        return res.status(400).json({
          success: false,
          error: "Invalid follow-up date."
        });
      }

      if (typeof followUpTime !== "string" ||
          !/^([01]\d|2[0-3]):[0-5]\d$/.test(followUpTime)) {
        return res.status(400).json({
          success: false,
          error: "Invalid follow-up time."
        });
      }
    }

    // Verify the lead is assigned to this employee.
    const { data: lead, error: leadError } = await req.supabase
      .from("LEADS 1")
      .select("id")
      .eq("id", leadId)
      .eq("assigned_employee_id", employeeId)
      .maybeSingle();

    if (leadError) throw leadError;

    if (!lead) {
      return res.status(403).json({
        success: false,
        error: "This lead is not assigned to you."
      });
    }

    // Save call log without changing existing lead data.
    const { data: log, error: logError } = await req.supabase
      .from("crm_call_logs")
      .insert({
        lead_id: leadId,
        employee_id: employeeId,
        call_method: "SIM",
        call_status,
        disposition,
        service_category: category,
        service_product: product,
        remarks: remarks || null,
        next_follow_up: followUpDate,
        follow_up_time: followUpTime
      })
      .select("*")
      .single();

    if (logError) throw logError;

    return res.status(201).json({
      success: true,
      message: "Call log saved successfully.",
      call: log
    });

  } catch (error) {
    console.error("Call logging error:", error.message);

    return res.status(500).json({
      success: false,
      error: "Unable to save call log."
    });
  }
});

/* ==========================================
   DIGITAL TATSAT CRM V4
   ADMIN CALL MONITORING API
   READ ONLY - NO DATA MODIFICATION
   ========================================== */

app.get(
  "/api/admin/call-logs",
  verifyAdmin,
  async (req, res) => {
    res.set("Cache-Control", "no-store");

    try {
      const { data, error } = await req.supabase
        .from("crm_call_logs")
        .select("*")
        .order("created_at", { ascending: false })
        .limit(500);

      if (error) throw error;

      const calls = data || [];

      const summary = {
        total_calls: calls.length,

        connected: calls.filter(
          c => c.call_status === "Connected"
        ).length,

        not_connected: calls.filter(
          c => c.call_status === "Not Connected"
        ).length,

        interested: calls.filter(
          c => c.disposition === "Interested"
        ).length,

        follow_ups: calls.filter(
          c => c.next_follow_up != null
        ).length
      };

      return res.status(200).json({
        success: true,
        summary,
        calls
      });

    } catch (error) {
      console.error(
        "Admin call monitoring:",
        error.message
      );

      return res.status(500).json({
        success: false,
        error:
          "Unable to load call logs. Check admin RLS permissions."
      });
    }
  }
);

/* ==========================================
   END ADMIN CALL MONITORING API
   ========================================== */

// =====================================
// START SERVER
// =====================================

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(
    `Digital TATSAT CRM V4 running on port ${PORT}`
  );
});
