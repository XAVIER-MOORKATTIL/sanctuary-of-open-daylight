require('dotenv').config();

const path = require('path');
const bcrypt = require('bcryptjs');
const cron = require('node-cron');
const express = require('express');
const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const MONGO_URI = process.env.MONGO_URI;
const BCRYPT_ROUNDS = 12;

if (!JWT_SECRET) {
  throw new Error('JWT_SECRET must be set in the environment.');
}

if (!MONGO_URI) {
  throw new Error('MONGO_URI must be set in the environment.');
}

const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    trim: true,
    maxlength: 100
  },
  password: {
    type: String,
    required: true,
    select: false
  },
  role: {
    type: String,
    enum: ['Abbot', 'Novice'],
    required: true
  },
  status: {
    type: String,
    default: 'Present in Daylight',
    required: true
  }
}, {
  collection: 'forbidden_genesis_users',
  timestamps: true
});

userSchema.index({ username: 1 }, { unique: true, name: 'unique_username' });
userSchema.index(
  { role: 1 },
  {
    unique: true,
    partialFilterExpression: { role: 'Abbot' },
    name: 'unique_abbot_role'
  }
);

const examenSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'SanctuaryUser',
    required: true,
    index: true
  },
  gratitudeAndWitnessing: {
    type: String,
    required: true,
    trim: true,
    maxlength: 10000
  },
  truthAndNonOwnership: {
    type: Boolean,
    required: true,
    validate: {
      validator: value => value === true,
      message: 'The affirmation must be accepted.'
    }
  },
  stillnessInDaylight: {
    type: Number,
    required: true,
    min: 1,
    max: 5,
    validate: {
      validator: Number.isInteger,
      message: 'stillnessInDaylight must be an integer from 1 to 5.'
    }
  },
  createdAt: {
    type: Date,
    default: Date.now
  }
}, {
  collection: 'forbidden_genesis_examens'
});

examenSchema.index({ createdAt: -1 });

const SanctuaryUser = mongoose.model('SanctuaryUser', userSchema);
const DaylightExamen = mongoose.model('DaylightExamen', examenSchema);

app.use(express.json({ limit: '16kb' }));
app.use(express.static(path.join(__dirname, 'public')));

function publicUser(user) {
  const allowedStatuses = ['Present in Daylight', 'Awaiting Reflection'];
  return {
    id: String(user._id),
    username: user.username,
    role: user.role,
    status: allowedStatuses.includes(user.status) ? user.status : 'Present in Daylight'
  };
}

function createToken(user) {
  return jwt.sign(
    { sub: String(user._id) },
    JWT_SECRET,
    { algorithm: 'HS256', expiresIn: '1h' }
  );
}

function isDuplicateAbbotError(error) {
  return error &&
    error.code === 11000 &&
    ((error.keyPattern && error.keyPattern.role === 1) ||
      (error.message && error.message.includes('unique_abbot_role')));
}

async function authenticate(req, res, next) {
  const authorization = req.get('authorization') || '';
  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    return res.status(401).json({ error: 'Authentication required.' });
  }

  let payload;
  try {
    payload = jwt.verify(match[1], JWT_SECRET, { algorithms: ['HS256'] });
  } catch (error) {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }

  if (!payload || typeof payload.sub !== 'string' ||
      !mongoose.isValidObjectId(payload.sub)) {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }

  try {
    const user = await SanctuaryUser.findById(payload.sub).select('username role status');
    if (!user) {
      return res.status(401).json({ error: 'Invalid or expired token.' });
    }

    req.user = user;
    return next();
  } catch (error) {
    return next(error);
  }
}

app.post('/api/register', async (req, res, next) => {
  try {
    const body = req.body || {};
    const { username, password } = body;

    if (typeof username !== 'string' || !username.trim() ||
        typeof password !== 'string' || !password) {
      return res.status(400).json({ error: 'username and password are required.' });
    }

    if (Buffer.byteLength(password, 'utf8') > 72) {
      return res.status(400).json({ error: 'password must not exceed 72 UTF-8 bytes.' });
    }

    const userCount = await SanctuaryUser.countDocuments();
    const user = new SanctuaryUser({
      username: username.trim(),
      password: await bcrypt.hash(password, BCRYPT_ROUNDS),
      role: userCount === 0 ? 'Abbot' : 'Novice'
    });

    try {
      await user.save();
    } catch (error) {
      if (!isDuplicateAbbotError(error)) {
        throw error;
      }

      user.role = 'Novice';
      await user.save();
    }

    return res.status(201).json({
      token: createToken(user),
      user: publicUser(user)
    });
  } catch (error) {
    return next(error);
  }
});

app.post('/api/login', async (req, res, next) => {
  try {
    const body = req.body || {};
    if (typeof body.username !== 'string' || typeof body.password !== 'string') {
      return res.status(400).json({ error: 'username and password are required.' });
    }

    const user = await SanctuaryUser.findOne({
      username: body.username.trim()
    }).select('+password');

    if (!user || !(await bcrypt.compare(body.password, user.password))) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    const currentUser = await SanctuaryUser.findById(user._id).select('username role status');
    if (!currentUser) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    return res.json({
      token: createToken(currentUser),
      user: publicUser(currentUser)
    });
  } catch (error) {
    return next(error);
  }
});

app.post('/api/examen', authenticate, async (req, res, next) => {
  try {
    const body = req.body || {};
    if (typeof body.gratitudeAndWitnessing !== 'string' ||
        !body.gratitudeAndWitnessing.trim() ||
        body.truthAndNonOwnership !== true ||
        !Number.isInteger(body.stillnessInDaylight) ||
        body.stillnessInDaylight < 1 ||
        body.stillnessInDaylight > 5) {
      return res.status(400).json({
        error: 'Provide Gratitude & Witnessing, the truth and non-ownership affirmation, and a peaceful rating from 1 to 5.'
      });
    }

    const session = await mongoose.startSession();
    let examen;
    try {
      await session.withTransaction(async () => {
        const [createdExamen] = await DaylightExamen.create([{
          userId: req.user._id,
          gratitudeAndWitnessing: body.gratitudeAndWitnessing.trim(),
          truthAndNonOwnership: true,
          stillnessInDaylight: body.stillnessInDaylight
        }], { session });
        examen = createdExamen;

        await SanctuaryUser.updateOne(
          { _id: req.user._id },
          { $set: { status: 'Present in Daylight' } },
          { session }
        );
      });
    } finally {
      await session.endSession();
    }

    return res.status(201).json({ examen });
  } catch (error) {
    return next(error);
  }
});

app.get('/api/examen', authenticate, async (req, res, next) => {
  try {
    const examens = await DaylightExamen.find({
      userId: req.user._id,
      gratitudeAndWitnessing: { $exists: true }
    })
      .select('_id gratitudeAndWitnessing stillnessInDaylight createdAt')
      .sort({ createdAt: -1, _id: -1 })
      .lean();
    return res.json({ examens });
  } catch (error) {
    return next(error);
  }
});

app.delete('/api/examen/:id', authenticate, async (req, res, next) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(404).json({ error: 'Examen not found.' });
    }

    const deleted = await DaylightExamen.findOneAndDelete({
      _id: req.params.id,
      userId: req.user._id,
      gratitudeAndWitnessing: { $exists: true }
    });

    if (!deleted) {
      return res.status(404).json({ error: 'Examen not found.' });
    }

    return res.json({ message: 'Examen removed from your journal.' });
  } catch (error) {
    return next(error);
  }
});

app.get('/api/abbot/stats', authenticate, async (req, res, next) => {
  if (req.user.role !== 'Abbot') {
    return res.status(403).json({ error: 'Abbot role required.' });
  }

  try {
    const [userTotals, examenTotals] = await Promise.all([
      SanctuaryUser.aggregate([
        {
          $group: {
            _id: null,
            totalNovices: {
              $sum: { $cond: [{ $eq: ['$role', 'Novice'] }, 1, 0] }
            },
            novicesAwaitingReflection: {
              $sum: {
                $cond: [
                  {
                    $and: [
                      { $eq: ['$role', 'Novice'] },
                      { $eq: ['$status', 'Awaiting Reflection'] }
                    ]
                  },
                  1,
                  0
                ]
              }
            }
          }
        }
      ]),
      DaylightExamen.aggregate([
        { $match: { gratitudeAndWitnessing: { $exists: true } } },
        {
          $group: {
            _id: null,
            averageStillnessInDaylight: { $avg: '$stillnessInDaylight' },
            totalExamenEntries: { $sum: 1 }
          }
        }
      ])
    ]);

    const users = userTotals[0] || {};
    const examens = examenTotals[0] || {};
    return res.json({
      averageStillnessInDaylight: examens.averageStillnessInDaylight === undefined
        ? null
        : examens.averageStillnessInDaylight,
      totalNovices: users.totalNovices || 0,
      totalExamenEntries: examens.totalExamenEntries || 0,
      novicesAwaitingReflection: users.novicesAwaitingReflection || 0
    });
  } catch (error) {
    return next(error);
  }
});

const fallbackMeditation = {
  quote: 'In honest daylight, attend gently to what is here; let each breath make room for gratitude.',
  author: 'The Sanctuary of Open Daylight'
};

app.get('/api/meditation', async (req, res) => {
  try {
    const response = await fetch('https://zenquotes.io/api/random', {
      signal: AbortSignal.timeout(5000)
    });
    if (!response.ok) {
      throw new Error(`ZenQuotes returned HTTP ${response.status}.`);
    }

    const data = await response.json();
    if (!Array.isArray(data) || !data[0] ||
        typeof data[0].q !== 'string' || typeof data[0].a !== 'string') {
      throw new Error('ZenQuotes returned an invalid response.');
    }

    return res.json({ quote: data[0].q, author: data[0].a });
  } catch (error) {
    console.warn('Meditation service unavailable; using the daylight axiom.', error.message);
    return res.json(fallbackMeditation);
  }
});

app.use((req, res) => {
  res.status(404).json({ error: 'Not found.' });
});

app.use((error, req, res, next) => {
  if (res.headersSent) {
    return next(error);
  }

  if (error.name === 'ValidationError' || error.name === 'CastError') {
    return res.status(400).json({ error: 'Invalid request data.' });
  }

  if (error.code === 11000) {
    return res.status(409).json({ error: 'That username is already registered.' });
  }

  if (error.status === 400 || error.status === 413) {
    return res.status(error.status).json({ error: 'Invalid request body.' });
  }

  console.error('Request failed:', error);
  return res.status(500).json({ error: 'Internal server error.' });
});

async function markInactiveNovices() {
  const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const activeUserIds = await DaylightExamen.distinct('userId', {
    gratitudeAndWitnessing: { $exists: true },
    createdAt: { $gte: cutoff }
  });

  const result = await SanctuaryUser.updateMany(
    { role: 'Novice', _id: { $nin: activeUserIds } },
    { $set: { status: 'Awaiting Reflection' } }
  );
  console.info(`Daylight reflection check updated ${result.modifiedCount} novice account(s).`);
}

async function startServer() {
  await mongoose.connect(MONGO_URI, { serverSelectionTimeoutMS: 10000 });
  await Promise.all([
    SanctuaryUser.createIndexes(),
    DaylightExamen.createIndexes()
  ]);

  cron.schedule('0 0 * * *', () => {
    markInactiveNovices().catch(error => {
      console.error('Scheduled reflection check failed:', error);
    });
  });

  app.listen(PORT, () => {
    console.info(`The Sanctuary of Open Daylight is listening on port ${PORT}.`);
  });
}

startServer().catch(error => {
  console.error('Server startup failed:', error);
  process.exit(1);
});
